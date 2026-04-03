"""
waf_engine.py — Core WAF Rule Engine
--------------------------------------
Loads rules from rules.json, analyzes HTTP requests,
makes allow/block decisions, and logs all events.
"""

import re
import json
import uuid
import logging
from datetime import datetime
from collections import defaultdict
from pathlib import Path


# ─── Logging Setup ────────────────────────────────────────────────────────────

logging.basicConfig(
    filename="waf.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
logger = logging.getLogger("WAF")


# ─── Severity Ordering ────────────────────────────────────────────────────────

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
SEVERITY_COLORS = {
    "Low": "\033[94m",       # Blue
    "Medium": "\033[93m",    # Yellow
    "High": "\033[91m",      # Red
    "Critical": "\033[1;91m" # Bold Red
}
RESET = "\033[0m"


# ─── Rule Loader ──────────────────────────────────────────────────────────────

class RuleLoader:
    """Loads and compiles WAF rules from a JSON config file."""

    def __init__(self, rules_path: str = "rules.json"):
        self.rules_path = Path(rules_path)
        self.rules = []
        self._load()

    def _load(self):
        if not self.rules_path.exists():
            raise FileNotFoundError(f"Rules file not found: {self.rules_path}")

        with open(self.rules_path) as f:
            config = json.load(f)

        for rule in config.get("rules", []):
            # Pre-compile regex patterns for performance
            rule["compiled_patterns"] = [
                re.compile(p, re.IGNORECASE) for p in rule["patterns"]
            ]
            self.rules.append(rule)

        logger.info(f"Loaded {len(self.rules)} WAF rules from {self.rules_path}")

    def get_rules(self):
        return self.rules

    def add_custom_rule(self, rule: dict):
        """Add a rule at runtime (without modifying the JSON file)."""
        rule["compiled_patterns"] = [
            re.compile(p, re.IGNORECASE) for p in rule.get("patterns", [])
        ]
        self.rules.append(rule)


# ─── Request Parser ───────────────────────────────────────────────────────────

class HTTPRequest:
    """Represents an incoming HTTP request with all its components."""

    def __init__(self, method: str, url: str, headers: dict = None,
                 params: dict = None, body: str = "", ip: str = "127.0.0.1"):
        self.id = str(uuid.uuid4())[:8]
        self.method = method.upper()
        self.url = url
        self.headers = headers or {}
        self.params = params or {}
        self.body = body
        self.ip = ip
        self.timestamp = datetime.now()

    def get_targets(self) -> dict:
        """Return a dict of all inspectable fields grouped by target type."""
        header_str = " ".join(
            f"{k}: {v}" for k, v in self.headers.items()
        )
        param_str = " ".join(
            f"{k}={v}" for k, v in self.params.items()
        )
        return {
            "url": self.url,
            "headers": header_str,
            "params": param_str,
            "body": self.body
        }

    def __repr__(self):
        return f"<Request [{self.method}] {self.url} from {self.ip}>"


# ─── Match Result ─────────────────────────────────────────────────────────────

class MatchResult:
    """Stores details of a rule match."""

    def __init__(self, rule: dict, target: str, matched_value: str, matched_pattern: str):
        self.rule_id = rule["id"]
        self.rule_name = rule["name"]
        self.category = rule["category"]
        self.severity = rule["severity"]
        self.action = rule["action"]
        self.description = rule["description"]
        self.target = target
        self.matched_value = matched_value[:100]  # Truncate for safety
        self.matched_pattern = matched_pattern

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "action": self.action,
            "target": self.target,
            "matched_value": self.matched_value,
            "matched_pattern": self.matched_pattern,
            "description": self.description
        }


# ─── WAF Decision ─────────────────────────────────────────────────────────────

class WAFDecision:
    """The final decision made by the WAF for a given request."""

    def __init__(self, request: HTTPRequest, matches: list):
        self.request = request
        self.matches = matches
        self.blocked = any(m.action == "block" for m in matches)
        self.action = "BLOCKED" if self.blocked else "ALLOWED"

        # Highest severity among all matches
        if matches:
            self.severity = max(
                matches, key=lambda m: SEVERITY_ORDER.get(m.severity, 0)
            ).severity
        else:
            self.severity = None

    def to_dict(self):
        return {
            "request_id": self.request.id,
            "timestamp": self.request.timestamp.isoformat(),
            "ip": self.request.ip,
            "method": self.request.method,
            "url": self.request.url,
            "action": self.action,
            "severity": self.severity,
            "matches": [m.to_dict() for m in self.matches]
        }


# ─── Attack Tracker ───────────────────────────────────────────────────────────

class AttackTracker:
    """Tracks attack history for analytics and repeated-attacker detection."""

    def __init__(self):
        self.total_requests = 0
        self.total_blocked = 0
        self.total_allowed = 0
        self.attacks_by_ip = defaultdict(int)
        self.attacks_by_category = defaultdict(int)
        self.attacks_by_severity = defaultdict(int)
        self.recent_logs = []          # Last 100 decisions
        self.blocked_ips = set()       # IPs blocked after threshold
        self.ip_threshold = 5          # Block IP after N attacks

    def record(self, decision: WAFDecision):
        self.total_requests += 1
        if decision.blocked:
            self.total_blocked += 1
            self.attacks_by_ip[decision.request.ip] += 1
            for match in decision.matches:
                self.attacks_by_category[match.category] += 1
                self.attacks_by_severity[match.severity] += 1

            # Auto-block repeat offenders
            if self.attacks_by_ip[decision.request.ip] >= self.ip_threshold:
                self.blocked_ips.add(decision.request.ip)
        else:
            self.total_allowed += 1

        # Keep last 100 logs in memory for dashboard
        self.recent_logs.append(decision.to_dict())
        if len(self.recent_logs) > 100:
            self.recent_logs.pop(0)

    def is_blocked_ip(self, ip: str) -> bool:
        return ip in self.blocked_ips

    def get_analytics(self) -> dict:
        top_ip = max(self.attacks_by_ip, key=self.attacks_by_ip.get, default=None)
        top_cat = max(self.attacks_by_category, key=self.attacks_by_category.get, default=None)
        return {
            "total_requests": self.total_requests,
            "total_blocked": self.total_blocked,
            "total_allowed": self.total_allowed,
            "block_rate": round(
                (self.total_blocked / self.total_requests * 100) if self.total_requests else 0, 1
            ),
            "top_attacker_ip": top_ip,
            "top_attack_category": top_cat,
            "attacks_by_ip": dict(self.attacks_by_ip),
            "attacks_by_category": dict(self.attacks_by_category),
            "attacks_by_severity": dict(self.attacks_by_severity),
            "auto_blocked_ips": list(self.blocked_ips)
        }


# ─── WAF Engine ───────────────────────────────────────────────────────────────

class WAFEngine:
    """
    Main WAF Engine.
    Orchestrates rule loading, request analysis, decisions, and logging.
    """

    def __init__(self, rules_path: str = "rules.json"):
        self.loader = RuleLoader(rules_path)
        self.tracker = AttackTracker()
        print(f"\033[92m[WAF] Engine initialized — {len(self.loader.rules)} rules loaded.\033[0m\n")

    def analyze(self, request: HTTPRequest) -> WAFDecision:
        """
        Core analysis function.
        1. Check if IP is already auto-blocked.
        2. Scan all request targets against all rules.
        3. Return a WAFDecision with all match details.
        """
        matches = []
        targets = request.get_targets()

        # Step 1: IP blacklist check
        if self.tracker.is_blocked_ip(request.ip):
            # Create a synthetic "blocked IP" match
            fake_match = MatchResult(
                rule={
                    "id": "IP-BAN", "name": "Repeated Attacker - IP Banned",
                    "category": "IP_BLACKLIST", "severity": "Critical",
                    "action": "block", "description": "IP auto-banned after repeated attacks"
                },
                target="ip", matched_value=request.ip, matched_pattern="IP_BLACKLIST"
            )
            matches.append(fake_match)

        # Step 2: Rule matching
        for rule in self.loader.get_rules():
            for target_name in rule["targets"]:
                target_value = targets.get(target_name, "")
                if not target_value:
                    continue

                for pattern in rule["compiled_patterns"]:
                    if pattern.search(target_value):
                        match = MatchResult(
                            rule=rule,
                            target=target_name,
                            matched_value=target_value,
                            matched_pattern=pattern.pattern
                        )
                        matches.append(match)
                        break  # One match per rule is enough

        # Step 3: Build and record decision
        decision = WAFDecision(request, matches)
        self.tracker.record(decision)
        self._log(decision)
        return decision

    def _log(self, decision: WAFDecision):
        """Write decision to log file and print to console."""
        color = "\033[91m" if decision.blocked else "\033[92m"
        sev_color = SEVERITY_COLORS.get(decision.severity, "") if decision.severity else ""

        print(f"{color}[{decision.action}]{RESET} "
              f"[{decision.request.timestamp.strftime('%H:%M:%S')}] "
              f"IP={decision.request.ip} | "
              f"{decision.request.method} {decision.request.url[:60]}")

        if decision.matches:
            for m in decision.matches:
                print(f"         └── Rule: {m.rule_id} | {m.rule_name} | "
                      f"Severity: {sev_color}{m.severity}{RESET} | Target: {m.target}")

        # Structured log entry
        log_entry = json.dumps(decision.to_dict())
        if decision.blocked:
            logger.warning(log_entry)
        else:
            logger.info(log_entry)

    def get_analytics(self) -> dict:
        return self.tracker.get_analytics()

    def print_analytics(self):
        """Print a formatted analytics summary to the console."""
        a = self.get_analytics()
        print("\n" + "="*60)
        print("  📊  WAF ANALYTICS SUMMARY")
        print("="*60)
        print(f"  Total Requests   : {a['total_requests']}")
        print(f"  Allowed          : \033[92m{a['total_allowed']}\033[0m")
        print(f"  Blocked          : \033[91m{a['total_blocked']}\033[0m")
        print(f"  Block Rate       : {a['block_rate']}%")
        print(f"  Top Attacker IP  : {a['top_attacker_ip'] or 'N/A'}")
        print(f"  Most Common Attack: {a['top_attack_category'] or 'N/A'}")
        print(f"  Auto-Banned IPs  : {', '.join(a['auto_blocked_ips']) or 'None'}")

        print("\n  Attacks by Severity:")
        for sev in ["Critical", "High", "Medium", "Low"]:
            count = a["attacks_by_severity"].get(sev, 0)
            bar = "█" * count
            color = SEVERITY_COLORS.get(sev, "")
            print(f"    {color}{sev:<10}{RESET} | {bar} {count}")

        print("\n  Attacks by Category:")
        for cat, count in sorted(a["attacks_by_category"].items(), key=lambda x: -x[1]):
            bar = "█" * count
            print(f"    {cat:<20} | {bar} {count}")

        print("="*60)
