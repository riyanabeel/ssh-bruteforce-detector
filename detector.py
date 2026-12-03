import argparse
import ipaddress
import json
import logging
import os
import re
import subprocess
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

FAILED_PATTERNS = [
    re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
    ),
    re.compile(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
    ),
]


def load_config(config_path: str = "config.json") -> dict:
    with open(config_path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def setup_logger(alert_log_path: str) -> logging.Logger:
    os.makedirs(os.path.dirname(alert_log_path), exist_ok=True)
    logger = logging.getLogger("ssh_bruteforce_detector")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(alert_log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def parse_timestamp(raw_ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        current_year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{current_year} {raw_ts}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)


def is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def extract_failed_attempts(log_path: str, logger: logging.Logger) -> list[tuple[datetime, str, str]]:
    events: list[tuple[datetime, str, str]] = []
    if not os.path.exists(log_path):
        logger.warning("Auth log not found at %s", log_path)
        return events

    with open(log_path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            for pattern in FAILED_PATTERNS:
                match = pattern.match(line)
                if match:
                    ip_str = match.group("ip")
                    if not is_valid_ip(ip_str):
                        continue
                    ts = parse_timestamp(match.group("ts"))
                    user = match.group("user")
                    events.append((ts, ip_str, user))
                    break

    events.sort(key=lambda item: item[0])
    return events


def block_ip_windows(ip_str: str, apply_firewall: bool, logger: logging.Logger) -> None:
    rule_name = f"Block_SSH_BruteForce_{ip_str}"
    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        f"remoteip={ip_str}",
        "protocol=TCP",
        "localport=22",
    ]

    if not apply_firewall:
        logger.info("DRY-RUN BLOCK | ip=%s | command=%s", ip_str, " ".join(cmd))
        return

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode == 0:
            logger.warning("FIREWALL BLOCKED | ip=%s | rule=%s", ip_str, rule_name)
        else:
            logger.error(
                "FIREWALL BLOCK FAILED | ip=%s | stderr=%s",
                ip_str,
                result.stderr.strip(),
            )
    except FileNotFoundError:
        logger.error("netsh command unavailable on this platform.")


def analyze_logs(config: dict, apply_firewall: bool, logger: logging.Logger) -> None:
    max_failures = int(config["max_failures"])
    window = timedelta(seconds=int(config["window_seconds"]))
    whitelist = set(config.get("whitelist_ips", []))

    events = extract_failed_attempts(config["log_path"], logger)
    logger.info("Parsed %d failed SSH login event(s) from %s", len(events), config["log_path"])

    ip_windows: dict[str, deque[datetime]] = defaultdict(deque)
    ip_users: dict[str, set[str]] = defaultdict(set)
    flagged_ips: set[str] = set()

    for ts, ip_str, user in events:
        if ip_str in whitelist:
            continue

        dq = ip_windows[ip_str]
        dq.append(ts)
        ip_users[ip_str].add(user)

        while dq and (ts - dq[0]) > window:
            dq.popleft()

        if len(dq) >= max_failures and ip_str not in flagged_ips:
            flagged_ips.add(ip_str)
            logger.warning(
                "BRUTE-FORCE DETECTED | ip=%s | failures_in_window=%d | users=%s",
                ip_str,
                len(dq),
                sorted(ip_users[ip_str]),
            )
            block_ip_windows(ip_str, apply_firewall, logger)

    logger.info("Analysis complete. Total flagged IP(s): %d", len(flagged_ips))


def main() -> None:
    parser = argparse.ArgumentParser(description="Automated SSH Brute-Force Detector & Blocker")
    parser.add_argument("--config", default="config.json", help="Path to config file")
    parser.add_argument(
        "--apply-firewall",
        action="store_true",
        help="Apply Windows Firewall block rules instead of dry-run",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    logger = setup_logger(config["alert_log_path"])
    apply_mode = args.apply_firewall or (config.get("firewall_mode") == "live")
    analyze_logs(config, apply_mode, logger)


if __name__ == "__main__":
    main()