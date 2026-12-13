
import hashlib

from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any


class WazuhNormalizer:

    EVENT_TYPES = {
        "4624": "successful_login",
        "4625": "failed_login",
        "4672": "privileged_login",
        "4688": "process_creation",
        "4689": "process_termination",
        "5156": "network_connection",
        "5157": "connection_attempt",
        "1102": "audit_log_cleared",
        "4720": "user_created",
        "4726": "user_deleted",
        "4740": "account_locked",
        "7045": "service_installed",
    }

    @staticmethod
    def map_severity(level):

        level = int(level or 0)

        if level >= 12:
            return "critical"

        if level >= 8:
            return "high"

        if level >= 5:
            return "medium"

        return "low"

    @staticmethod
    def normalize_ip(value):

        if not value:
            return None

        try:
            return str(ip_address(str(value).strip()))
        except ValueError:
            return None

    @classmethod
    def normalize(
        cls,
        hit: dict[str, Any],
    ) -> dict[str, Any]:

        source = hit.get("_source") or {}

        agent = source.get("agent") or {}
        rule = source.get("rule") or {}
        data = source.get("data") or {}

        windows = data.get("win") or {}
        system = windows.get("system") or {}
        eventdata = windows.get("eventdata") or {}

        event_code = str(system.get("eventID", ""))

        provider = str(
            system.get("providerName", "")
        ).lower()

        channel = str(
            system.get("channel", "")
        ).lower()

        rule_id = str(rule.get("id", "unknown"))

        event_type = f"wazuh_rule_{rule_id}"

        if channel == "security":
            event_type = cls.EVENT_TYPES.get(
                event_code,
                f"windows_event_{event_code}",
            )

        elif "sysmon" in provider or "sysmon" in channel:

            sysmon_types = {
                "1": "process_creation",
                "3": "network_connection",
                "5": "process_termination",
                "11": "file_creation",
                "22": "dns_query",
            }

            event_type = sysmon_types.get(
                event_code,
                f"sysmon_event_{event_code}",
            )

        elif event_code == "7045" and channel == "system":
            event_type = "service_installed"

        elif event_code:
            event_type = f"windows_event_{event_code}"

        timestamp = (
            source.get("@timestamp")
            or source.get("timestamp")
            or system.get("systemTime")
        )

        if not timestamp:
            raise ValueError("Missing Wazuh timestamp")

        event_time = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if event_time.tzinfo is None:
            raise ValueError("Timestamp has no timezone")

        event_time = event_time.astimezone(timezone.utc)

        source_ip = cls.normalize_ip(
            eventdata.get("ipAddress")
            or eventdata.get("sourceIp")
            or eventdata.get("sourceAddress")
            or data.get("srcip")
        )

        destination_ip = cls.normalize_ip(
            eventdata.get("destinationIp")
            or eventdata.get("destAddress")
            or eventdata.get("destinationAddress")
            or data.get("dstip")
        )

        username = (
            eventdata.get("targetUserName")
            or eventdata.get("subjectUserName")
            or eventdata.get("user")
            or data.get("srcuser")
        )

        process_name = (
            eventdata.get("newProcessName")
            or eventdata.get("image")
            or eventdata.get("processName")
            or eventdata.get("application")
        )

        destination_port = (
            eventdata.get("destinationPort")
            or eventdata.get("destPort")
            or data.get("dstport")
        )

        document_id = hit.get("_id")
        index_name = hit.get("_index")

        if not document_id or not index_name:
            raise ValueError("Missing Wazuh document identity")

        unique_key = f"{index_name}:{document_id}"

        event_id = "WAZUH-" + hashlib.sha256(
            unique_key.encode("utf-8")
        ).hexdigest()

        return {
            "event_id": event_id,
            "source": "wazuh",
            "event_type": event_type[:100],
            "severity": cls.map_severity(
                rule.get("level")
            ),
            "event_time": event_time,
            "host_name": (
                agent.get("name")
                or system.get("computer")
            ),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "username": (
                str(username)[:255]
                if username else None
            ),
            "process_name": (
                str(process_name)[:255]
                if process_name else None
            ),
            "raw_event": {
                "wazuh_index": index_name,
                "wazuh_document_id": document_id,
                "wazuh_rule_id": rule_id,
                "wazuh_rule_level": rule.get("level"),
                "wazuh_rule_description": rule.get(
                    "description"
                ),
                "windows_event_id": event_code,
                "destination_port": destination_port,
                "test": False,
                "original_event": source,
            },
        }
