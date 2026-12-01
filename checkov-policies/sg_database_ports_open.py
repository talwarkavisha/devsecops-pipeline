"""
CKV_CUSTOM_1 - database ports must never be reachable from the internet.

Checkov's built-in checks cover SSH (22) and RDP (3389) but not database ports.
An exposed database is one of the most common causes of cloud data breaches,
so this project adds its own check.
"""
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

DATABASE_PORTS = {
    1433: "MS SQL Server", 1521: "Oracle", 3306: "MySQL/MariaDB",
    5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


def _first(value):
    """Checkov wraps most HCL values in a one-item list."""
    return value[0] if isinstance(value, list) and len(value) == 1 else value


def _rule_exposes_db_port(rule):
    cidrs = set(_first(rule.get("cidr_blocks")) or []) | set(_first(rule.get("ipv6_cidr_blocks")) or [])
    if not cidrs & OPEN_CIDRS:
        return False
    try:
        low, high = int(_first(rule.get("from_port"))), int(_first(rule.get("to_port")))
    except (TypeError, ValueError):
        return False
    if str(_first(rule.get("protocol"))) == "-1":  # all protocols = all ports
        return True
    return any(low <= port <= high for port in DATABASE_PORTS)


class SecurityGroupDatabasePortsOpen(BaseResourceCheck):
    def __init__(self):
        super().__init__(
            name="Ensure no security group allows ingress from 0.0.0.0/0 to database ports",
            id="CKV_CUSTOM_1",
            categories=[CheckCategories.NETWORKING],
            supported_resources=["aws_security_group", "aws_security_group_rule"],
        )

    def scan_resource_conf(self, conf):
        if "ingress" in conf:  # aws_security_group with inline rules
            rules = conf["ingress"]
        elif _first(conf.get("type")) == "ingress":  # aws_security_group_rule
            rules = [conf]
        else:
            return CheckResult.PASSED
        for rule in rules:
            if isinstance(rule, dict) and _rule_exposes_db_port(rule):
                return CheckResult.FAILED
        return CheckResult.PASSED


check = SecurityGroupDatabasePortsOpen()
