//! Whether names are answered and sites open through Smart DNS.
use super::*;

/// When the next check is due. Turning Smart DNS on or off and changing its
/// check remove this file.
const NEXT: &str = "smart-dns-health-next";
/// The check itself has turned Smart DNS off for the whole computer. The client
/// of the person looks for this file and goes on through the VPN. Turning Smart
/// DNS on or off removes it.
pub(super) const GAVE_UP: &str = "smart-dns-gave-up";

/// One check that is due.
pub(super) struct Round {
    ticket: String,
    settings: HealthSettings,
    first: bool,
    /// Networks to check, or `None` for the whole computer.
    services: Vec<Option<String>>,
}
pub(super) enum Verdict {
    Works,
    /// The computer uses another network now.
    Unused,
    Broken(String),
}

/// A long check must not keep the person from turning Smart DNS off: the lock
/// is free while `measure` runs and is taken again for what follows from it.
/// `None` instead of the lock means that another action is busy or that this
/// program has to end, and then nothing follows.
pub(super) fn without_lock<L, T>(
    lock: L,
    measure: impl FnOnce() -> T,
    again: impl FnOnce() -> Option<L>,
) -> Option<(L, T)> {
    drop(lock);
    let measured = measure();
    again().map(|lock| (lock, measured))
}

impl Context {
    pub(super) fn record_failure(&self, reason: &str) -> Result<()> {
        save(
            &support("smart-dns-last-error"),
            format!("{} · {reason}", now()).as_bytes(),
            0o644,
        )
    }

    /// The short part of the job, under the lock. Tells what to check, if anything.
    pub(super) fn begin_health(&self) -> Result<Option<Round>> {
        if let Err(error) = voice::expire(false) {
            let _ = self.record_failure(&error);
        }
        // Only this program may shorten the logs of the privileged jobs.
        for path in bez_platform::log_files::own_logs(Path::new("/Library/Logs")) {
            let _ = bez_platform::log_files::shorten(&path);
        }
        self.fallback_health()?;
        if !exists(&support("smart-dns-network.plist")) {
            return self.stop_idle_watch().map(|()| None);
        }
        if complete_empty_dns_snapshot(&self.snapshot()?, || {
            self.disable(None)?;
            self.stop_idle_watch()
        })? {
            return Ok(None);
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
                self.give_up(|| self.disable(None))?;
                self.record_failure("Smart DNS не отвечает. Прежний DNS восстановлен.")?;
                return Ok(None);
            }
        }
        let settings = self.settings()?;
        if settings.mode == "off" {
            return Ok(None);
        }
        let next_path = support(NEXT);
        if exists(&next_path) {
            let next = read_text(&next_path)?
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid DNS health schedule")?;
            if next > now() && next <= now() + 600 {
                return Ok(None);
            }
        }
        let ticket = (now() + settings.interval).to_string();
        save(&next_path, ticket.as_bytes(), 0o600)?;
        let startup = support("smart-dns-health-start");
        let first = exists(&startup);
        if first {
            remove(&startup)?;
        }
        let services = if exists(&support("smart-dns-global")) {
            vec![None]
        } else {
            let saved = self.snapshot()?;
            self.primary_services()?
                .into_iter()
                .filter(|service| saved.contains(service))
                .map(Some)
                .collect()
        };
        Ok(Some(Round {
            ticket,
            settings,
            first,
            services,
        }))
    }
    /// The long part: only asks, changes nothing, and so needs no lock.
    pub(super) fn measure(&self, round: &Round) -> Result<Vec<(Option<String>, Verdict)>> {
        let settings = &round.settings;
        let deadline = Instant::now() + Duration::from_secs(settings.budget_seconds().min(85));
        if round.first {
            self.pause(Duration::from_secs(settings.grace))?;
        }
        round
            .services
            .iter()
            .map(|service| {
                let verdict = self.try_connection(service.as_deref(), settings, deadline)?;
                Ok((service.clone(), verdict))
            })
            .collect()
    }
    /// Acts on what was measured, under the lock again. Whoever changed Smart
    /// DNS or its check meanwhile removed the ticket: the verdict is then about
    /// something that is no more.
    pub(super) fn settle(
        &self,
        round: &Round,
        verdicts: Vec<(Option<String>, Verdict)>,
    ) -> Result<()> {
        self.cancellation()?;
        let next = support(NEXT);
        if !exists(&next) || read_text(&next)? != round.ticket {
            return Ok(());
        }
        let owned = self.snapshot()?;
        for (service, verdict) in verdicts {
            if service.as_ref().is_some_and(|id| !owned.contains(id)) {
                continue;
            }
            let stays =
                self.give_up(|| self.apply_verdict(service.as_deref(), &round.settings, verdict))?;
            if !stays {
                break;
            }
        }
        self.stop_idle_watch()
    }
    /// Leaves word for the client when Smart DNS of the whole computer went away
    /// in this step. One network that a person set by hand is not its business.
    fn give_up<T>(&self, step: impl FnOnce() -> Result<T>) -> Result<T> {
        let whole = support("smart-dns-global");
        let before = exists(&whole);
        let done = step()?;
        if before && !exists(&whole) {
            save(&support(GAVE_UP), b"", 0o644)?;
        }
        Ok(done)
    }
    /// Asks and acts at once, inside an action of the person that has the lock.
    pub(super) fn check_connection(
        &self,
        selected: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<bool> {
        if settings.mode == "off" {
            return Ok(true);
        }
        let verdict = self.try_connection(selected, settings, deadline)?;
        self.apply_verdict(selected, settings, verdict)
    }
    fn primary(&self, selected: Option<&str>) -> Result<bool> {
        Ok(match selected {
            Some(selected) => self.primary_services()?.contains(selected),
            None => true,
        })
    }
    fn try_connection(
        &self,
        selected: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<Verdict> {
        if !self.primary(selected)? {
            return Ok(Verdict::Unused);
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
                Ok(()) => return Ok(Verdict::Works),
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
        Ok(Verdict::Broken(reason))
    }
    /// Whether Smart DNS stays.
    fn apply_verdict(
        &self,
        selected: Option<&str>,
        settings: &HealthSettings,
        verdict: Verdict,
    ) -> Result<bool> {
        let reason = match verdict {
            Verdict::Unused => return Ok(true),
            Verdict::Works => {
                remove(&support("smart-dns-last-error"))?;
                return Ok(true);
            }
            Verdict::Broken(reason) => reason,
        };
        if !self.primary(selected)? {
            return Ok(true);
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
