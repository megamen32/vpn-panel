//! Whether names are answered and sites open through Smart DNS.
use super::*;

impl Context {
    pub(super) fn record_failure(&self, reason: &str) -> Result<()> {
        save(
            &support("smart-dns-last-error"),
            format!("{} · {reason}", now()).as_bytes(),
            0o644,
        )
    }

    pub(super) fn periodic_health(&self) -> Result<()> {
        if let Err(error) = voice::expire(false) {
            let _ = self.record_failure(&error);
        }
        // Only this program may shorten the logs of the privileged jobs.
        for path in bez_platform::log_files::own_logs(Path::new("/Library/Logs")) {
            let _ = bez_platform::log_files::shorten(&path);
        }
        self.fallback_health()?;
        if !exists(&support("smart-dns-network.plist")) {
            return self.stop_idle_watch();
        }
        if complete_empty_dns_snapshot(&self.snapshot()?, || {
            self.disable(None)?;
            self.stop_idle_watch()
        })? {
            return Ok(());
        }
        self.sync_hosts(None)?;
        // A disabled remote probe must not leave a dead local resolver selected.
        if !loaded(LABEL)?
            || !self
                .dig(PROBE, false, None)
                .is_ok_and(|answers| answers.iter().any(|ip| ip == "127.0.0.1"))
        {
            self.pause(Duration::from_secs(2))?;
            if !self
                .dig(PROBE, true, None)
                .is_ok_and(|answers| answers.iter().any(|ip| ip == "127.0.0.1"))
            {
                self.disable(None)?;
                return self.record_failure("Smart DNS не отвечает. Прежний DNS восстановлен.");
            }
        }
        let settings = self.settings()?;
        if settings.mode == "off" {
            return Ok(());
        }
        let next_path = support("smart-dns-health-next");
        if exists(&next_path) {
            let next = read_text(&next_path)?
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid DNS health schedule")?;
            if next > now() && next <= now() + 600 {
                return Ok(());
            }
        }
        save(
            &next_path,
            (now() + settings.interval).to_string().as_bytes(),
            0o600,
        )?;
        let deadline = Instant::now() + Duration::from_secs(settings.budget_seconds().min(85));
        let startup = support("smart-dns-health-start");
        if exists(&startup) {
            remove(&startup)?;
            self.pause(Duration::from_secs(settings.grace))?;
        }
        if exists(&support("smart-dns-global")) {
            self.check_connection(None, &settings, deadline)?;
        } else {
            let saved = self.snapshot()?;
            for selected in self.primary_services()? {
                if saved.contains(&selected)
                    && !self.check_connection(Some(&selected), &settings, deadline)?
                {
                    break;
                }
            }
        }
        self.stop_idle_watch()
    }
    pub(super) fn check_connection(
        &self,
        selected: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<bool> {
        if settings.mode == "off" {
            return Ok(true);
        }
        if let Some(selected) = selected {
            if !self.primary_services()?.contains(selected) {
                return Ok(true);
            }
        }
        let mut reason = "macOS не выбрала локальный DNS".to_owned();
        for attempt in 0..settings.attempts {
            self.cancellation()?;
            let result = (|| {
                let output = run(
                    "/usr/sbin/scutil",
                    &["--dns"],
                    None,
                    remaining(deadline, Duration::from_secs(3))?,
                )?;
                if !primary_dns_applied(&String::from_utf8_lossy(&output)) {
                    return Err("macOS не выбрала локальный DNS".into());
                }
                self.verify_site_route(settings, deadline)?;
                if self.https_status(
                    "https://www.google.com/generate_204",
                    None,
                    settings,
                    deadline,
                )? != "204"
                {
                    return Err("Google не вернул HTTP 204".into());
                }
                Ok(())
            })();
            match result {
                Ok(()) => {
                    remove(&support("smart-dns-last-error"))?;
                    return Ok(true);
                }
                Err(error) => reason = error,
            }
            if attempt + 1 < settings.attempts && Instant::now() < deadline {
                self.pause(
                    Duration::from_secs(settings.retry_delay)
                        .min(deadline.saturating_duration_since(Instant::now())),
                )?;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        self.cancellation()?;
        if let Some(selected) = selected {
            if !self.primary_services()?.contains(selected) {
                return Ok(true);
            }
        }
        if settings.mode == "warn" {
            self.record_failure(&format!("{reason}. Smart DNS оставлен включённым."))?;
            return Ok(true);
        }
        self.disable(selected)?;
        self.record_failure(&format!("{reason}. Прежний DNS восстановлен."))?;
        Ok(false)
    }
    pub(super) fn verify_site_route(
        &self,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<()> {
        let answers = self.dig("example.com", false, Some(deadline))?;
        if !answers
            .iter()
            .filter_map(|answer| answer.parse::<std::net::Ipv4Addr>().ok())
            .any(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_private()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
            })
        {
            return Err("Smart DNS не разрешает публичные домены".into());
        }
        let answers = self.dig("chatgpt.com", false, Some(deadline))?;
        let alias = answers.iter().find(|answer| {
            answer.as_str() == "203.0.113.1"
                || answer.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                    let octets = ip.octets();
                    octets[0] == 198 && matches!(octets[1], 18 | 19)
                })
        });
        if let Some(alias) = alias {
            let resolve = format!("chatgpt.com:443:{alias}");
            let code = self.https_status(
                "https://chatgpt.com/cdn-cgi/trace",
                Some(&resolve),
                settings,
                deadline,
            )?;
            if !matches!(code.parse::<u16>(), Ok(100..=599)) {
                return Err("HTTPS через виртуальный адрес и Xray недоступен".into());
            }
        }
        if answers.is_empty() {
            let port = DNS_PORT.to_string();
            let output = try_run(
                "/usr/bin/dig",
                &[
                    "@127.0.0.1",
                    "-p",
                    &port,
                    "chatgpt.com",
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                None,
                remaining(deadline, Duration::from_secs(3))?,
            )?;
            if !String::from_utf8_lossy(&output.stdout).contains("status: NXDOMAIN") {
                return Err("Smart DNS не получил ответ для проверки маршрута".into());
            }
        }
        Ok(())
    }
    pub(super) fn https_status(
        &self,
        url: &str,
        resolve: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<String> {
        self.cancellation()?;
        let timeout = remaining(deadline, Duration::from_secs(settings.timeout))?;
        let max_time = format!("{:.3}", timeout.as_secs_f64());
        let connect_time = format!("{:.3}", timeout.as_secs_f64().min(5.0));
        let mut args = vec![
            "-q",
            "--silent",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--noproxy",
            "*",
            "--connect-timeout",
            &connect_time,
            "--max-time",
            &max_time,
        ];
        if let Some(resolve) = resolve {
            args.extend(["--resolve", resolve]);
        }
        args.push(url);
        let output = try_run_guarded("/usr/bin/curl", &args, None, timeout, Some(&self.stop))?;
        if output.success {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        } else {
            Ok(String::new())
        }
    }
    pub(super) fn dig(
        &self,
        name: &str,
        tcp: bool,
        deadline: Option<Instant>,
    ) -> Result<Vec<String>> {
        let port = DNS_PORT.to_string();
        let mut args = vec![
            "@127.0.0.1",
            "-p",
            &port,
            name,
            "A",
            "+short",
            "+time=1",
            "+tries=1",
        ];
        if tcp {
            args.push("+tcp");
        }
        let timeout = match deadline {
            Some(deadline) => remaining(deadline, Duration::from_secs(3))?,
            None => Duration::from_secs(3),
        };
        let result = try_run_guarded("/usr/bin/dig", &args, None, timeout, Some(&self.stop))?;
        if !result.success {
            return Ok(Vec::new());
        }
        Ok(String::from_utf8_lossy(&result.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }
}
