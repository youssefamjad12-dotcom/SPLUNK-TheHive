# SPLUNK-TheHive
# Configuration

Before running the script, fill in your **Splunk** and **TheHive** information.

### 1. Splunk

Replace:

* `IP_SPLUNK` → Your Splunk IP address
* `USER` → Your Splunk username
* `PASSWORD` → Your Splunk password

Example:

```python
"host": "https://192.168.1.10:8089",
"username": "admin",
"password": "your_password",
```

### 2. TheHive

Replace:

* `IP_THEHIVE` → Your TheHive IP address
* `API_THEHIVE` → Your TheHive API key

Example:

```python
"url": "http://192.168.1.20:9000",
"api_key": "your_thehive_api_key",
```

> **Important:** TheHive API key must belong to an admin or a user with permission to create alerts/cases.

### What you need to fill

```text
IP_SPLUNK     → Splunk IP
USER          → Splunk username
PASSWORD      → Splunk password
IP_THEHIVE    → TheHive IP
API_THEHIVE   → TheHive API Key
```

That's it. You don't need to change the other values unless you want to customize the monitoring settings.
