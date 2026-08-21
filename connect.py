import requests
import time
import json
from datetime import datetime
import logging
from typing import Dict, List, Set
import re
import signal
import sys
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SPLUNK_CONFIG = {
    "host": "https://IP_SPLUNK:8089",
    "username": "USER",
    "password": "PASSWORD",
    "search_query": 'search source="/var/log/auth.log" "Failed password"',
    "interval_seconds": 1,
}

THEHIVE_CONFIG = {
    "url": "http://IP_THHIVE:9000",
    "api_key": "API_THEHIVE", #make sure API of admin or user have creat permession 
    "severity": 2,
    "tlp": 2
}

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s', datefmt='%H:%M:%S')
logger = logging.getLogger(__name__)

class SplunkToTheHiveRealtime:
    def __init__(self):
        self.seen_events: Set[str] = set()
        self.running = True
        self.total_alerts = 0
        self.total_checks = 0
        self.splunk_session = self.get_splunk_session()
        signal.signal(signal.SIGINT, self.shutdown)
        signal.signal(signal.SIGTERM, self.shutdown)
        
    def shutdown(self, signum, frame):
        logger.info(f"\n{'='*60}")
        logger.info(f"SHUTDOWN - Checks: {self.total_checks} | Alerts: {self.total_alerts}")
        logger.info(f"{'='*60}")
        self.running = False
        sys.exit(0)
        
    def get_splunk_session(self) -> requests.Session:
        session = requests.Session()
        session.verify = False
        session.auth = (SPLUNK_CONFIG["username"], SPLUNK_CONFIG["password"])
        return session
    
    def get_event_id(self, event: Dict) -> str:
        return f"{event.get('_time', '')}:{event.get('_raw', '')[:100]}"
    
    def search_splunk(self) -> List[Dict]:
        search_url = f"{SPLUNK_CONFIG['host']}/services/search/jobs/export"
        payload = {
            "search": f"{SPLUNK_CONFIG['search_query']} | head 100",
            "output_mode": "json"
        }
        try:
            response = self.splunk_session.post(search_url, data=payload, stream=True, timeout=5)
            response.raise_for_status()
            events = []
            for line in response.iter_lines():
                if line:
                    try:
                        data = json.loads(line.decode('utf-8'))
                        if 'result' in data:
                            events.append(data['result'])
                        elif 'lastrow' in data:
                            break
                    except json.JSONDecodeError:
                        continue
            return events
        except Exception as e:
            logger.debug(f"Splunk query failed: {e}")
            return []
    
    def extract_observables(self, event: Dict) -> List[Dict]:
        observables = []
        _raw = event.get('_raw', '')
        ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        ips = re.findall(ip_pattern, _raw)
        for ip in set(ips):
            if ip not in ['127.0.0.1', '::1', '0.0.0.0']:
                observables.append({"dataType": "ip", "data": ip, "message": "Source IP from failed login"})
        username_pattern = r'user (\w+)|invalid user (\w+)'
        usernames = re.findall(username_pattern, _raw)
        for user_tuple in usernames:
            username = user_tuple[0] or user_tuple[1]
            if username:
                observables.append({"dataType": "mail", "data": f"{username}@failed.login", "message": f"Username: {username}"})
        port_pattern = r'port (\d+)'
        ports = re.findall(port_pattern, _raw)
        for port in set(ports):
            observables.append({"dataType": "other", "data": f"port:{port}", "message": "Source port"})
        return observables
    
    def create_thehive_alert(self, event: Dict) -> bool:
        _raw = event.get('_raw', '')
        timestamp = event.get('_time', datetime.now().isoformat())
        ips = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', _raw)
        source_ip = ips[0] if ips else "unknown"
        usernames = re.findall(r'user (\w+)|invalid user (\w+)', _raw)
        username = "unknown"
        if usernames:
            username = usernames[0][0] or usernames[0][1]
        source_ref = f"splunk-realtime-{int(time.time() * 1000)}"
        alert_data = {
            "type": "splunk_realtime",
            "source": "splunk",
            "sourceRef": source_ref,
            "title": f"FAILED SSH LOGIN - {username}@{source_ip}",
            "description": f"Time: {timestamp}\nSource IP: {source_ip}\nUsername: {username}\nLog: {_raw}",
            "severity": THEHIVE_CONFIG['severity'],
            "tlp": THEHIVE_CONFIG['tlp'],
            "tags": ["realtime", "ssh-failure", "splunk"],
            "status": "New"
        }
        observables = self.extract_observables(event)
        if observables:
            alert_data["observables"] = observables
        thehive_endpoint = f"{THEHIVE_CONFIG['url']}/api/v1/alert"
        headers = {"Authorization": f"Bearer {THEHIVE_CONFIG['api_key']}", "Content-Type": "application/json"}
        try:
            response = requests.post(thehive_endpoint, headers=headers, json=alert_data, timeout=5)
            logger.info(f"TheHive status: {response.status_code}")
            logger.info(f"TheHive response: {response.text}")
            if response.status_code == 201:
                self.total_alerts += 1
                logger.info(f"ALERT #{self.total_alerts}: {username}@{source_ip}")
                return True
            logger.error(
            f"TheHive rejected alert: "
            f"HTTP {response.status_code} - {response.text}")
            return False
        except Exception as e:
            logger.debug(f"Alert error: {e}")
            return False
    
    def test_connections(self) -> bool:
        logger.info("Testing Splunk...")
        test_events = self.search_splunk()
        if test_events is not None:
            logger.info(f"Splunk OK ({len(test_events)} events found)")
        else:
            logger.error("Splunk connection failed")
            return False
        logger.info("Testing TheHive...")
        try:
            status_endpoint = f"{THEHIVE_CONFIG['url']}/api/v1/status"
            headers = {"Authorization": f"Bearer {THEHIVE_CONFIG['api_key']}"}
            response = requests.get(status_endpoint, headers=headers, timeout=10)
            if response.status_code == 200:
                logger.info("TheHive OK")
            else:
                logger.error("TheHive connection failed")
                return False
        except Exception as e:
            logger.error(f"TheHive error: {e}")
            return False
        return True
    
    def run(self):
        print(f"\n{'='*60}")
        print(f"REAL-TIME SPLUNK -> THEHIVE MONITOR")
        print(f"Splunk: {SPLUNK_CONFIG['host']}")
        print(f"TheHive: {THEHIVE_CONFIG['url']}")
        print(f"Interval: {SPLUNK_CONFIG['interval_seconds']} second(s)")
        print(f"{'='*60}\n")
        
        if not self.test_connections():
            logger.error("Connection test failed. Exiting.")
            return
        
        logger.info("Loading existing events...")
        initial_events = self.search_splunk()
        for event in initial_events:
            self.seen_events.add(self.get_event_id(event))
        logger.info(f"Loaded {len(self.seen_events)} existing events")
        logger.info("MONITORING ACTIVE - Press Ctrl+C to stop\n")
        
        while self.running:
            try:
                self.total_checks += 1
                current_events = self.search_splunk()
                new_events = []
                for event in current_events:
                    event_id = self.get_event_id(event)
                    if event_id not in self.seen_events:
                        new_events.append(event)
                        self.seen_events.add(event_id)
                if new_events:
                    logger.info(f"DETECTED: {len(new_events)} new event(s)")
                    for event in new_events:
                        self.create_thehive_alert(event)
                    logger.info(f"Total alerts: {self.total_alerts}")
                elif self.total_checks % 30 == 0:
                    logger.info(f"Monitoring... (Checks: {self.total_checks}, Alerts: {self.total_alerts})")
                time.sleep(SPLUNK_CONFIG['interval_seconds'])
            except KeyboardInterrupt:
                self.shutdown(None, None)
                break
            except Exception as e:
                logger.error(f"Error: {e}")
                time.sleep(1)

if __name__ == "__main__":
    monitor = SplunkToTheHiveRealtime()
    monitor.run()