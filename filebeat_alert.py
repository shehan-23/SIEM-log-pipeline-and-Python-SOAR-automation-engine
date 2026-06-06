from dotenv import load_dotenv
load_dotenv()
import os
import requests
import json
import time
from datetime import datetime, timedelta

# --- CONFIGURATION ---
ELASTICSEARCH_URL = "http://127.0.0.1:9200/filebeat-*/_search"

WEBHOOK_URL = WEBHOOK_URL = os.environ.get("WEBHOOK_URL", "YOUR_WEBHOOK_URL_HERE")"https://webhook.site/66c7d484-fb35-4e6d-b2d4-42a2d7268c59" 
THRESHOLD = 2  
CHECK_INTERVAL_SECONDS = 10

def send_webhook_alert(count, alert_logs):
    payload = {
        "username": "Linux SIEM Monitor",
        "embeds": [
            {
                "title": "🚨 SYSTEM AUTHENTICATION FAILURE DETECTED 🚨",
                "description": f"The SIEM alerting engine detected anomalous login activity on host infrastructure.",
                "color": 15158332, 
                "fields": [
                    {"name": "Total Failed Events", "value": str(count), "inline": True},
                    {"name": "Target Host", "value": ", ".join(set(alert_logs['hosts'])), "inline": True},
                    {"name": "Attempted Users", "value": ", ".join(set(alert_logs['users'])), "inline": True}
                ],
                "footer": {"text": f"SecOps Live Pipeline • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"}
            }
        ]
    }
    
    try:
        response = requests.post(WEBHOOK_URL, json=payload)
        if response.status_code in [200, 204]:
            print("Successfully dispatched security alert to notification channel.")
        else:
            print(f"Failed to dispatch alert. Status: {response.status_code}")
    except Exception as e:
        print(f"Webhook connection error: {e}")

def monitor_system_logs():
    time_window = (datetime.utcnow() - timedelta(hours=24)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "bool": {
                            "should": [
                                {"match": {"message": "password"}},
                                {"term": {"event.outcome": "failure"}}
                            ]
                        }
                    },
                    {"range": {"@timestamp": {"gte": time_window}}}
                ]
            }
        },
        "size": 50
    }
    
    try:
        headers = {'Content-Type': 'application/json'}
        response = requests.get(ELASTICSEARCH_URL, headers=headers, data=json.dumps(query))
        results = response.json()
        
        hits = results.get('hits', {}).get('hits', [])
        hit_count = len(hits)
        
        if hit_count > THRESHOLD:
            print(f"⚠️ Security Event! Found {hit_count} authentication anomalies. Alerting analyst...")
            
            alert_logs = {'users': [], 'hosts': []}
            for hit in hits:
                source = hit.get('_source', {})
                alert_logs['users'].append(source.get('user', {}).get('name', 'unknown'))
                alert_logs['hosts'].append(source.get('host', {}).get('hostname', 'unknown'))
            
            send_webhook_alert(hit_count, alert_logs)
            
    except Exception as e:
        print(f"Error communicating with Elasticsearch cluster: {e}")

print("Linux Security Automation Script is running... Monitoring real terminal logs.")
try:
    while True:
        monitor_system_logs()
        time.sleep(CHECK_INTERVAL_SECONDS)
except KeyboardInterrupt:
    print("\nMonitoring stopped.")
