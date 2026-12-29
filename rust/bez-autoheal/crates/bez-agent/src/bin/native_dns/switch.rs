//! Smart DNS on and off, whole or for one network.
use super::*;

impl Context {
    pub(super) fn enable(&self, input: &Value, selected: Option<&str>) -> Result<()> {
        self.cancellation()?;
        if tailscale::configured(self.uid)? {
            return Err(
                "именами сайтов сейчас управляет режим Tailscale. Выключите его в разделе Tailscale, и Smart DNS включится".into(),
            );
        }
        let socks = match input.get("socksPort") {
            Some(value) => value
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v >= 1024)
                .ok_or("Некорректный порт SOCKS")?,
            None => 28108,
        };
        let payload = if input.is_array() {
            json!({"rules":input})
        } else {
            input.clone()
        };
        let config =
            compile_smart_dns_config(&payload, "macos", &support("smart-dns-cache.db"), socks)
                .map_err(|error| error.to_string())?;
        let settings = self.settings()?;
        let snapshot = support("smart-dns-network.plist");
        let plist = daemon(LABEL);
        if exists(&snapshot) && exists(&plist) {
            let existing = read_json(&support("smart-dns.json"))?;
            let native_sites = existing
                .get("inbounds")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|value| {
                        value.get("tag").and_then(Value::as_str) == Some("sites")
                            && value.get("type").and_then(Value::as_str) == Some("tun")
                    })
                });
            if !native_sites {
                self.disable(None)?;
            }
        }
        let was_active = exists(&snapshot) && exists(&plist);
        if exists(&snapshot) != exists(&plist) {
            return Err(
                "Незавершённая настройка Smart DNS. Выключите Smart DNS и повторите.".into(),
            );
        }
        let pending = PendingActivation::new(
            was_active,
            self.snapshot()?,
            exists(&support("smart-dns-global")),
        );
        save(
            &support("smart-dns-pending.json"),
            &serde_json::to_vec(&pending).map_err(|e| e.to_string())?,
            0o600,
        )?;
        // A crash cannot leave DNS pointing to a dead resolver: the guardian is
        // installed before the first engine/preferences mutation and shares this flock.
        if let Err(error) = self.install_watch(true, &settings) {
            remove(&support("smart-dns-pending.json"))?;
            return Err(error);
        }
        let result = (|| {
            if !was_active {
                self.start_engine(&config)?;
            }
            self.cancellation()?;
            if !self
                .dig(PROBE, false, None)?
                .iter()
                .any(|answer| answer == "127.0.0.1")
            {
                return Err("Локальный Smart DNS не отвечает".into());
            }
            self.preferences("apply", selected)?;
            if self.snapshot()?.is_empty() {
                return Err(
                    "Smart DNS activation did not record ownership of any network service".into(),
                );
            }
            self.cancellation()?;
            flush_dns();
            self.sync_hosts(selected)?;
            if selected.is_none() {
                let mut applied = false;
                for _ in 0..20 {
                    self.cancellation()?;
                    if self.system_dns()? {
                        applied = true;
                        break;
                    }
                    self.pause(Duration::from_millis(250))?;
                }
                if !applied {
                    return Err("macOS не выбрала локальный DNS-сервер BezVPN; проверьте другой подключённый VPN".into());
                }
                self.suspend_hosts()?;
                save(&support("smart-dns-global"), b"", 0o600)?;
            }
            remove(&support("smart-dns-last-error"))?;
            remove(&support("smart-dns-health-next"))?;
            if settings.mode == "warn" {
                save(&support("smart-dns-health-start"), b"", 0o600)?;
            }
            if settings.mode == "strict" {
                let deadline =
                    Instant::now() + Duration::from_secs(settings.budget_seconds().min(85));
                self.pause(Duration::from_secs(settings.grace))?;
                if !self.check_connection(selected, &settings, deadline)? {
                    return Err("Smart DNS отключён: проверка не пройдена. Прежние настройки DNS восстановлены.".into());
                }
                save(
                    &support("smart-dns-health-next"),
                    (now() + settings.interval).to_string().as_bytes(),
                    0o600,
                )?;
            }
            self.cancellation()?;
            self.install_watch(false, &settings)?;
            remove(&support("smart-dns-pending.json"))?;
            Ok(())
        })();
        if let Err(error) = result {
            if let Err(rollback) = self.recover_pending() {
                let _ = self.record_failure(&format!("{error}. DNS rollback pending: {rollback}"));
                return Err(format!("{error}; DNS rollback pending: {rollback}"));
            }
            return Err(error);
        }
        Ok(())
    }
    pub(super) fn start_engine(&self, config: &Value) -> Result<()> {
        let config_path = support("smart-dns.json");
        save(
            &config_path,
            &serde_json::to_vec(config).map_err(|e| e.to_string())?,
            0o600,
        )?;
        run(
            ENGINE,
            &[
                "check",
                "-c",
                config_path.to_str().ok_or("Invalid DNS config path")?,
            ],
            None,
            Duration::from_secs(8),
        )?;
        self.cancellation()?;
        let plist = daemon(LABEL);
        save_plist(
            &plist,
            &json!({
                "Label": LABEL, "ProgramArguments": [ENGINE, "run", "-c", config_path],
                "RunAtLoad": true, "KeepAlive": true,
                "StandardOutPath": "/Library/Logs/BezVPN-smart-dns.log",
                "StandardErrorPath": "/Library/Logs/BezVPN-smart-dns.log"
            }),
        )?;
        run(
            "/bin/launchctl",
            &["enable", &service(LABEL)],
            None,
            Duration::from_secs(5),
        )?;
        run(
            "/bin/launchctl",
            &[
                "bootstrap",
                "system",
                plist.to_str().ok_or("Invalid DNS daemon path")?,
            ],
            None,
            Duration::from_secs(8),
        )?;
        for _ in 0..6 {
            self.cancellation()?;
            if self
                .dig(PROBE, false, None)?
                .iter()
                .any(|answer| answer == "127.0.0.1")
                && self
                    .dig(PROBE, true, None)?
                    .iter()
                    .any(|answer| answer == "127.0.0.1")
            {
                return Ok(());
            }
            self.pause(Duration::from_millis(250))?;
        }
        Err(format!(
            "Local Smart DNS did not open TCP and UDP port {DNS_PORT}"
        ))
    }
    pub(super) fn disable(&self, selected: Option<&str>) -> Result<()> {
        let _ = voice::expire(true);
        let snapshot = support("smart-dns-network.plist");
        if exists(&snapshot) {
            if let Some(selected) = selected {
                let before = self.snapshot()?;
                if before.iter().any(|id| id == selected) {
                    self.preferences("restore", Some(selected))?;
                }
                flush_dns();
                let remaining = self.snapshot()?;
                if remaining.iter().any(|id| id == selected) {
                    return Err(
                        "Selected DNS service was not restored; saved preferences retained".into(),
                    );
                }
                if !remaining.is_empty() {
                    self.sync_hosts(None)?;
                    return Ok(());
                }
            }
            self.preferences("restore", None)?;
            flush_dns();
            if !self.snapshot()?.is_empty() {
                return Err("Some DNS services are unavailable; saved preferences and resolver retained for retry".into());
            }
            self.resume_hosts()?;
            remove(&snapshot)?;
        } else {
            // Recover an interrupted hosts suspension even when no DNS apply completed.
            self.resume_hosts()?;
        }
        if loaded(LABEL)? {
            run(
                "/bin/launchctl",
                &["bootout", &service(LABEL)],
                None,
                Duration::from_secs(8),
            )?;
        }
        remove(&daemon(LABEL))?;
        for name in [
            "smart-dns.json",
            "smart-dns-global",
            "smart-dns-health-start",
            "smart-dns-health-next",
        ] {
            remove(&support(name))?;
        }
        Ok(())
    }
    pub(super) fn recover_pending(&self) -> Result<()> {
        let path = support("smart-dns-pending.json");
        if !exists(&path) {
            return Ok(());
        }
        let pending: PendingActivation = serde_json::from_value(read_json(&path)?)
            .map_err(|_| "Invalid pending DNS activation journal")?;
        pending.validate()?;
        if !pending.before_active {
            self.disable(None)?;
        } else {
            let current = self.snapshot()?;
            for selected in pending.newly_selected(&current) {
                self.disable(Some(selected))?;
            }
            if self.snapshot()?.is_empty() {
                self.disable(None)?;
            } else {
                self.sync_hosts(None)?;
            }
            if pending.global_before && !self.snapshot()?.is_empty() {
                save(&support("smart-dns-global"), b"", 0o600)?;
            } else {
                remove(&support("smart-dns-global"))?;
            }
        }
        remove(&path)?;
        self.record_failure("Восстановлены настройки после прерванного включения Smart DNS.")?;
        self.stop_idle_watch()
    }
}
