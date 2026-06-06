import socket
import json
import time
import random

LOGSTASH_IP = "127.0.0.1"
LOGSTASH_PORT = 5044

# Simulated environment data
ips = ["192.168.1.50", "10.0.0.15", "172.16.5.109", "185.220.101.5"]
users = ["root", "admin", "user1", "ssh_deploy", "guest"]

def send_log(log_data):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((LOGSTASH_IP, LOGSTASH_PORT))
        s.sendall((json.dumps(log_data) + "\n").encode('utf-8'))
        s.close()
    except Exception as e:
        print(f"Error connecting to Logstash: {e}")

print("Simulating security logs... Press Ctrl+C to stop.")
try:
    for i in range(100):  # Sends 100 sample events
        is_failed = random.random() < 0.35 # 35% chance of being a failed attempt
        status = "failed" if is_failed else "success"
        message = "Failed password for invalid user" if is_failed else "Accepted password for user"
        
        log = {
            "event_id": i + 1,
            "service": "ssh",
            "source_ip": random.choice(ips) if is_failed else ips[0],
            "username": random.choice(users),
            "status": status,
            "message": f"{message} on port {random.randint(40000, 60000)}"
        }
        send_log(log)
        time.sleep(0.1) # Rapid streaming delay
    print("Simulation complete! 100 entries shipped to SIEM.")
except KeyboardInterrupt:
    print("\nSimulation stopped.")
