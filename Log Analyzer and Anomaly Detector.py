import json
import re
from collections import Counter

APACHE_PATTERN = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\d+)(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)
SYSLOG_PATTERN = re.compile(
    r'^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<prog>\S+?): (?:(?P<level>ERROR|CRITICAL|WARNING|INFO|DEBUG)\s+)?(?P<message>.+)$',
    re.IGNORECASE,
)
LEVEL_PATTERN = re.compile(r'\b(ERROR|CRITICAL|WARNING|INFO|DEBUG)\b', re.IGNORECASE)


def infer_level_from_status(status):
    if not status:
        return 'INFO'
    if status.startswith('5'):
        return 'ERROR'
    if status.startswith('4'):
        return 'WARNING'
    return 'INFO'


def parse_log_line(line):
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith('{'):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            level = (payload.get('level') or payload.get('severity') or payload.get('status') or 'INFO')
            message = payload.get('message') or payload.get('msg') or stripped
            ts = payload.get('ts') or payload.get('timestamp') or payload.get('time') or ''
            return {
                'ts': ts,
                'level': str(level).upper(),
                'message': str(message),
            }

    apache_match = APACHE_PATTERN.match(stripped)
    if apache_match:
        request = apache_match.group('request') or ''
        status = apache_match.group('status') or ''
        level_match = LEVEL_PATTERN.search(stripped)
        level = level_match.group(1).upper() if level_match else infer_level_from_status(status)
        message = request if request else stripped
        return {
            'ts': apache_match.group('ts'),
            'level': level,
            'message': message,
        }

    syslog_match = SYSLOG_PATTERN.match(stripped)
    if syslog_match:
        level = syslog_match.group('level')
        return {
            'ts': syslog_match.group('ts'),
            'level': level.upper() if level else 'INFO',
            'message': syslog_match.group('message').strip(),
        }

    level_match = LEVEL_PATTERN.search(stripped)
    level = level_match.group(1).upper() if level_match else 'INFO'
    return {
        'ts': '',
        'level': level,
        'message': stripped,
    }


def parse_log_file(filepath):
    entries = []
    with open(filepath, 'r', encoding='utf-8') as file:
        for line in file:
            entry = parse_log_line(line)
            if entry:
                entries.append(entry)
    return entries


def analyze(entries):
    levels = Counter(entry['level'] for entry in entries)
    msgs = Counter(entry['message'] for entry in entries)
    repeated = {msg: count for msg, count in msgs.items() if count > 3}
    total = len(entries)
    errors = levels.get('ERROR', 0) + levels.get('CRITICAL', 0)
    rate = (errors / total * 100) if total > 0 else 0
    return levels, repeated, rate, total


def report(levels, repeated, rate, total):
    print(f"Total log entries: {total}")
    print(f"Log levels distribution: {levels}")
    print(f"Repeated messages (more than 3 times): {repeated}")
    print(f"Error rate: {rate:.1f}%")
    if rate > 20:
        print("High error rate detected! Immediate attention required.")
    if repeated:
        print("Consider investigating the following repeated messages:")
        for msg, count in repeated.items():
            print(f"  - '{msg}' occurred {count} times")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: log_analyzer.py <logfile>")
        sys.exit(1)

    log_file = sys.argv[1]
    entries = parse_log_file(log_file)
    levels, repeated, rate, total = analyze(entries)
    report(levels, repeated, rate, total)
