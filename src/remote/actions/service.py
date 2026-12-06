"""One-use approval, supervised dispatch and read-only reconciliation."""

from datetime import datetime, timezone

from contract import (KINDS, PACKAGE, SERVICE, UBUNTU_PACKAGE, DefiniteFailure, EffectNotStarted, Rejected, canonical,
                      decode_revision, digest, encode_revision, expiry, failure_detail, require)


class ActionService:
    def __init__(self, host, journal, clock=None):
        self.host, self.journal = host, journal
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.production = bool(getattr(host, "production", False))

    def manifest(self, kind, targets):
        return {"protocol": 1, "machineId": self.host.machine, "bootId": self.host.boot,
                "policyHash": self.host.policy_hash, "kind": kind, "targets": targets,
                "baseline": self.host.inspect(kind, targets)}

    def handle(self, request):
        require(request["machineId"] == self.host.machine, "machineMismatch")
        if request["verb"] == "capabilities" and self.production:
            return {"protocol": 1, "ok": True, "machineId": self.host.machine,
                    "capabilities": self.host.capabilities()}
        if request["verb"] == "localProbe" and self.production:
            return {"protocol": 1, "ok": True, "machineId": self.host.machine,
                    "probe": self.host.local_probe(request["url"])}
        if request["verb"] == "inspect":
            return self.inspect(request)
        if request["verb"] == "status":
            return self.status(request)
        return self.accept(request)

    def inspect(self, request):
        blockers = []
        try:
            with self.host.exclusive():
                manifest = self.manifest(request["kind"], request["targets"])
        except Rejected as error:
            prefix = "The action profile is unavailable: " if self.production else "The isolated action profile is unavailable: "
            blockers = [prefix + error.code + "."]
            detail = getattr(error, "detail", None)
            if isinstance(detail, str) and detail.strip():
                blockers.append(detail.strip()[:240])
            manifest = {"protocol": 1, "machineId": self.host.machine, "bootId": self.host.boot,
                        "policyHash": self.host.policy_hash, "kind": request["kind"],
                        "targets": request["targets"], "baseline": {"blocked": error.code}}
        kind, baseline, targets = request["kind"], manifest["baseline"], request["targets"]
        packages = [dict(row, exclusions=[]) for row in baseline.get("packages", [])]
        workload = None
        if kind == "serviceRestart" and not blockers:
            unit = targets[0] if self.production else SERVICE
            deps = ["Allowlisted systemd unit in root policy"] if self.production else ["Disposable observation workload only"]
            workload = {"id": unit, "owner": "Systemd", "identity": digest(baseline),
                        "imageDigest": None, "dependencies": deps}
        if self.production:
            description, impact = self._production_summary(kind, targets, packages)
            adapter_version = "ubuntu-production-v1"
        else:
            description = {"aptRefresh": "Refresh only the root-owned offline qualification repository index.",
                           "packageUpdate": "Upgrade the data-only qualification package from 1.0 to 2.0.",
                           "serviceRestart": "Restart the disposable observation service."}[kind]
            official = kind == "packageUpdate" and targets == [UBUNTU_PACKAGE]
            impact = [description, "No production workload or regular Ubuntu package is included."]
            if official:
                description = "Upgrade only distro-info-data using the pinned, authenticated Ubuntu Noble archive."
                impact = [description, "Only verified distribution data and package documentation files may change.",
                          "Reviewed APT hooks are suppressed in this process for this script-free data package; global hooks remain unchanged.",
                          "No dependency additions, removals, downgrades, hold changes or automatic-mark changes are allowed."]
            adapter_version = "ubuntu-package-v1" if official else "ubuntu-actions-v1"
        return {"protocol": 1, "ok": True, "machineId": self.host.machine, "evidence": {
            "revision": encode_revision(manifest),
            "adapterVersion": adapter_version, "blockers": blockers,
            "impact": impact,
            "preconditions": ["The reviewed machine, boot, root policy and exact target baseline must still match.",
                              "No conflicting app shell or unresolved action may exist."],
            "verification": ["Verify the exact target state independently after the remote operation."],
            "recovery": (
                "Automatic drop-in rollback before reload if sshd -t or post-check fails"
                if kind == "configureSshdPqKex"
                else "No verified rollback"
            ),
            "packages": packages, "workload": workload,
            "executionDescription": description}}

    def _production_summary(self, kind, targets, packages):
        if kind == "serviceRestart":
            unit = targets[0]
            desc = f"Restart the allowlisted systemd service {unit}."
            return desc, [desc, "Running connections or child workers owned by this unit will be interrupted briefly."]
        if kind == "aptRefresh":
            desc = "Refresh Ubuntu APT package indexes using the existing configured sources."
            return desc, [desc, "No packages will be installed, upgraded, removed or unheld."]
        if kind == "configureSshdPqKex":
            desc = "Write root-owned /etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf, verify with sshd -t/-T, and reload sshd."
            return desc, [
                desc,
                "Active SSH sessions stay connected (reload only, never restart) and classical curve25519-sha256 fallback stays enabled.",
            ]
        desc = f"Upgrade {len(packages) or len(targets)} version-pinned Ubuntu package(s) without removals or downgrades."
        return desc, [desc, "Existing APT holds are preserved and dpkg --audit must remain clean."]

    def check_manifest(self, request):
        manifest = decode_revision(request["revision"], production=self.production)
        require(manifest["machineId"] == self.host.machine and manifest["bootId"] == self.host.boot
                and manifest["policyHash"] == self.host.policy_hash, "evidenceChanged")
        require(self.manifest(manifest["kind"], manifest["targets"]) == manifest, "evidenceChanged")
        return manifest

    def accept(self, request):
        manifest_kind = "serviceRestart"
        with self.host.exclusive():
            existing = self.journal.get(request["operationId"])
            if existing:
                item, _ = self.journal.accept(request)
                return self.reply(item)
            if self.production:
                can_retire = getattr(self.host, "can_retire_stale_unresolved", None)
                if callable(can_retire):
                    for row in self.journal.unresolved():
                        if (row["id"] != request["operationId"]
                                and self.host.job_active(row["id"]) is False
                                and can_retire()):
                            self.journal.retire_dead_unresolved(
                                row["id"],
                                failure_detail(Rejected("unexpectedFailure"), "execution", True),
                            )
            expiry(request["expiresAt"], self.clock())
            manifest = self.check_manifest(request)
            manifest_kind = manifest["kind"]
            item, created = self.journal.accept(request)
        if created:
            try:
                if self.production:
                    self.host.launch(request["operationId"], kind=manifest_kind)
                else:
                    self.host.launch(request["operationId"])
            except Exception:
                # Acceptance already exists. Never infer that a failed acknowledgement
                # means no job was registered, and never dispatch it a second time here.
                return self.reply(item, "unknown")
        return self.reply(item)

    def reply(self, item, status=None):
        return {"protocol": 1, "ok": True, "machineId": self.host.machine,
                "operationId": item["id"], "manifestHash": item["manifest_hash"],
                "status": status or item["status"],
                "verified": item["status"] == "completed" and bool(item["verified"])}

    def status(self, request):
        item = self.journal.get(request["operationId"])
        if item is None:
            return {"protocol": 1, "ok": True, "machineId": self.host.machine,
                    "operationId": request["operationId"], "manifestHash": request["manifestHash"],
                    "status": "unknown", "verified": False}
        require(item["manifest_hash"] == request["manifestHash"], "operationConflict")
        status = item["status"]
        if status in ("accepted", "running") and self.host.job_active(item["id"]) is not True:
            status = "unknown"
        return self.reply(item, status)

    def worker(self, operation_id):
        # A preview may acquire the helper lock after acceptance but before this
        # supervised process starts. Wait longer than its 20-second request limit.
        with self.host.exclusive(wait_seconds=25):
            item = self.journal.claim(operation_id)
            if item is None:
                return True
            try:
                expiry(item["expires_at"], self.clock())
                manifest = self.check_manifest({"revision": item["revision"]})
            except Exception as error:
                self.journal.finish(operation_id, "failed", failure_detail(error, "preconditions", False))
                return False
            try:
                self.host.perform(manifest)
            except EffectNotStarted as error:
                self.journal.finish(operation_id, "failed", failure_detail(error, "preconditions", False))
                return False
            except DefiniteFailure as error:
                self.journal.finish(operation_id, "failed", failure_detail(error, error.stage, True))
                return False
            except Exception as error:
                self.journal.finish(operation_id, "unknown", failure_detail(error, "execution", True))
                return False
            self.journal.finish(operation_id, "completed", "The exact target postconditions were verified.")
            return True

    def recover_unclaimed(self, operation_id):
        # Root-console-only recovery of the registration gap. It never reclaims a
        # Running operation. The worker still claims once and revalidates expiry.
        with self.host.exclusive():
            item = self.journal.get(operation_id)
            require(item is not None and item["status"] == "accepted", "recoveryNotPermitted")
            require(self.host.job_active(operation_id) is False, "jobStateUncertain")
            kind = decode_revision(item["revision"], production=self.production)["kind"] if self.production else "serviceRestart"
        if self.production:
            self.host.launch(operation_id, kind=kind)
        else:
            self.host.launch(operation_id)
