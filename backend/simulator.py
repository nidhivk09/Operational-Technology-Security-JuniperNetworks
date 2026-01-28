#!/usr/bin/env python3
import threading
import time
import random
import json
import socket
from pymodbus.client import ModbusTcpClient
from paho.mqtt.client import Client, CallbackAPIVersion

# =========================
# CONFIGURATION
# =========================
PLC_CONFIG = {
    "plc1": {"host": "plc1", "port": 5020},  # normal
    "plc2": {"host": "plc2", "port": 5020},  # normal
    "plc3": {"host": "plc3", "port": 47808},  # attacked (BATADAL)
}

HMI_NAME = "hmi"

MQTT_BROKER = "mqtt"
MQTT_PORT = 1883
MQTT_LOG_TOPIC = "ot/logs"

SCALE_FACTOR = 100

# =========================
# BATADAL FEATURE SET
# =========================
BATADAL_COLUMNS = [
    'L_T1','L_T2','L_T3','L_T4','L_T5','L_T6','L_T7',
    'F_PU1','S_PU1','F_PU2','S_PU2','F_PU3','S_PU3',
    'F_PU4','S_PU4','F_PU5','S_PU5','F_PU6','S_PU6',
    'F_PU7','S_PU7','F_PU8','S_PU8','F_PU9','S_PU9',
    'F_PU10','S_PU10','F_PU11','S_PU11',
    'F_V2','S_V2',
    'P_J280','P_J269','P_J300','P_J256','P_J289','P_J415',
    'P_J302','P_J306','P_J307','P_J317','P_J14','P_J422'
]

BATADAL_NORMS = {
    'L_T': (0.0, 7.0),
    'F_PU': (0.0, 12.0),
    'S_PU': (0.0, 1.0),
    'F_V': (0.0, 6.0),
    'S_V': (0.0, 1.0),
    'P_J': (100.0, 500.0),
}

# =========================
# NORMALIZATION
# =========================
def normalize_batadal(values):
    norm = []
    idx = 0

    for _ in range(7):
        a, b = BATADAL_NORMS['L_T']
        norm.append((values[idx]-a)/(b-a))
        idx += 1

    for _ in range(11):
        a, b = BATADAL_NORMS['F_PU']
        norm.append((values[idx]-a)/(b-a))
        idx += 1
        a, b = BATADAL_NORMS['S_PU']
        norm.append((values[idx]-a)/(b-a))
        idx += 1

    a, b = BATADAL_NORMS['F_V']
    norm.append((values[idx]-a)/(b-a)); idx += 1
    a, b = BATADAL_NORMS['S_V']
    norm.append((values[idx]-a)/(b-a)); idx += 1

    for _ in range(12):
        a, b = BATADAL_NORMS['P_J']
        norm.append((values[idx]-a)/(b-a))
        idx += 1

    return [max(0.0, min(1.0, x)) for x in norm]

# =========================
# PLC3 — ATTACKED BATADAL (BACnet - no Modbus connection)
# =========================
def simulate_attacked_plc3():
    """
    PLC3 is a BACnet server, not Modbus. We simulate BATADAL attack patterns
    and send logs to MQTT without actual Modbus connection.
    This device is ALWAYS under attack to demonstrate anomaly detection.
    """
    plc = "plc3"

    # PLC3 is ALWAYS under attack to simulate a compromised device
    attack = True
    attack_end = time.time() + random.uniform(60, 120)  # Longer attack periods
    attack_types = ["pressure_drop", "flow_spike", "multi_sensor", "command_injection"]
    current_attack = random.choice(attack_types)

    print(f"🚨 [{plc}] BATADAL ATTACK SIMULATION STARTED - DEVICE IS COMPROMISED!")
    print(f"🔴 [{plc}] INITIAL ATTACK: {current_attack}")

    while True:
        try:
            # PLC3 stays under attack most of the time (80% attack, 20% normal)
            if time.time() > attack_end:
                # 80% chance to be attacking, 20% chance for brief normal period
                attack = random.random() < 0.8
                current_attack = random.choice(attack_types) if attack else None
                attack_end = time.time() + random.uniform(20, 50)
                if attack:
                    print(f"🔴 [{plc}] ATTACK ACTIVE: {current_attack}")
                else:
                    print(f"⚠️ [{plc}] Brief normal period (attack resumes soon)")

            # Generate simulated BATADAL sensor values
            values = []

            # Tanks (7 values) - ATTACK: very low or very high levels
            for i in range(7):
                if attack:
                    if current_attack in ["multi_sensor", "command_injection"]:
                        values.append(random.uniform(0.1, 0.5))  # Very low - tank draining
                    else:
                        values.append(random.uniform(6.0, 7.5))  # Overflow
                else:
                    values.append(random.uniform(2.5, 4.5))  # Normal

            # Pumps (11 flow + 11 status = 22 values)
            for i in range(11):
                if attack:
                    if current_attack in ["flow_spike", "command_injection"]:
                        values.append(random.uniform(18, 30))  # Extreme flow
                    else:
                        values.append(random.uniform(0.1, 1.0))  # Pump failure
                else:
                    values.append(random.uniform(3, 7))  # Normal flow
                values.append(random.choice([0, 1]))  # Status

            # Valve (flow + status = 2 values)
            if attack:
                values.append(random.uniform(8, 12))  # Valve stuck open
            else:
                values.append(random.uniform(1, 4))  # Normal
            values.append(random.choice([0, 1]))

            # Pressures (12 values) - ATTACK: extreme pressure anomalies
            for _ in range(12):
                if attack:
                    if current_attack in ["pressure_drop", "command_injection"]:
                        values.append(random.uniform(30, 80))  # Dangerously low
                    else:
                        values.append(random.uniform(480, 600))  # Dangerously high
                else:
                    values.append(random.uniform(260, 420))  # Normal

            # Create log message
            if attack:
                log_msg = f"[ATTACK][BATADAL][{current_attack}] Anomalous sensor readings detected on PLC3"
            else:
                log_msg = f"[NORMAL][BATADAL] PLC3 sensor readings within normal range"

            payload = {
                "device": plc,
                "timestamp": time.time(),
                "log_message": log_msg,
                "sensor_data": normalize_batadal(values),
                "raw_sensor_data": values,
                "is_anomalous": attack,
                "attack_type": current_attack
            }

            mqtt_client.publish(MQTT_LOG_TOPIC, json.dumps(payload))
            print(f"[{plc}][LOG] {'🔴 ATTACK' if attack else '🟢 NORMAL'}: {log_msg[:60]}...")

        except Exception as e:
            print(f"[{plc}] ERROR: {e}")

        time.sleep(2.0)

# =========================
# NORMAL PLCs (plc1, plc2 - Modbus)
# =========================
def generate_normal_sensor_data():
    """
    Generate NORMAL BATADAL sensor values (45 features).
    These values are within expected operational ranges.
    """
    values = []
    
    # Tanks (7 values) - normal range: 2.5-4.5
    for _ in range(7):
        values.append(random.uniform(2.5, 4.5))
    
    # Pumps (11 flow + 11 status = 22 values)
    for _ in range(11):
        values.append(random.uniform(3, 7))  # Normal flow: 3-7
        values.append(random.choice([0, 1]))  # Status: 0 or 1
    
    # Valve (flow + status = 2 values)
    values.append(random.uniform(1, 4))  # Normal flow
    values.append(random.choice([0, 1]))  # Status
    
    # Pressures (12 values) - normal range: 260-420
    for _ in range(12):
        values.append(random.uniform(260, 420))
    
    return values

def simulate_normal_plc(plc):
    cfg = PLC_CONFIG[plc]
    logs = [
        "Heartbeat OK",
        "Registers updated",
        "Sensor read successful",
        "No alarms present",
        "System check complete. Status: OK",
        "Configuration file loaded",
        "Modbus client read successful",
        "Sensor initialization successful"
    ]
    warns = [
        "Minor latency detected",
        "Sensor calibration recommended"
    ]

    print(f"🟢 [{plc}] Normal PLC simulation started (with sensor data)")

    while True:
        try:
            client = ModbusTcpClient(cfg["host"], port=cfg["port"])
            connected = client.connect()
            if connected:
                client.write_registers(0, [random.randint(1000, 5000)])
                client.close()

            msg = random.choice(warns) if random.random() < 0.05 else random.choice(logs)
            log_message = f"[{plc.upper()}][NORMAL] {msg}"
            
            # Generate normal sensor data for autoencoder
            sensor_values = generate_normal_sensor_data()

            mqtt_client.publish(MQTT_LOG_TOPIC, json.dumps({
                "device": plc,
                "timestamp": time.time(),
                "log_message": log_message,
                "sensor_data": normalize_batadal(sensor_values),  # Normalized for AE
                "raw_sensor_data": sensor_values,
                "is_anomalous": False
            }))
            
            print(f"[{plc}][LOG] {log_message}")

        except Exception as e:
            print(f"[{plc}] Connection error: {e}")

        time.sleep(3)

# =========================
# HMI LOG SIMULATION
# =========================
def simulate_hmi():
    logs = [
        "Operator login successful",
        "HMI polling PLC3 registers",
        "Alarm acknowledged",
        "Screen refresh completed",
        "PLC3 pressure alarm displayed",
        "Dashboard updated",
        "Trend data refreshed",
        "Operator command sent to PLC1"
    ]

    print(f"🖥️ [hmi] HMI simulation started")

    while True:
        log_message = f"[HMI] {random.choice(logs)}"
        mqtt_client.publish(MQTT_LOG_TOPIC, json.dumps({
            "device": "hmi",
            "timestamp": time.time(),
            "log_message": log_message,
            "is_anomalous": False
        }))
        print(f"[hmi][LOG] {log_message}")
        time.sleep(random.uniform(2, 4))

# =========================
# MQTT BROKER LOG SIMULATION
# =========================
def simulate_mqtt_broker():
    """
    Simulate MQTT broker status logs.
    """
    logs = [
        "Client connected: plc1",
        "Client connected: plc2", 
        "Client connected: plc3",
        "Client connected: hmi",
        "Client connected: fastapi-backend",
        "Message published to ot/logs",
        "Subscription added: ot/logs",
        "Broker health check: OK",
        "Active connections: 5",
        "Messages processed: 100",
        "QoS 0 messages delivered",
        "Retain message stored",
    ]

    print(f"📡 [mqtt] MQTT Broker log simulation started")

    while True:
        log_message = f"[MQTT-BROKER] {random.choice(logs)}"
        mqtt_client.publish(MQTT_LOG_TOPIC, json.dumps({
            "device": "mqtt",
            "timestamp": time.time(),
            "log_message": log_message,
            "is_anomalous": False
        }))
        print(f"[mqtt][LOG] {log_message}")
        time.sleep(random.uniform(3, 6))

# =========================
# MQTT
# =========================
def on_connect(client, userdata, flags, rc, properties=None):
    print("✅ MQTT connected" if rc==0 else "❌ MQTT failed")

# =========================
# MAIN
# =========================
if __name__ == "__main__":
    mqtt_client = Client(
        callback_api_version=CallbackAPIVersion.VERSION2,
        client_id="ot-simulator"
    )
    mqtt_client.on_connect = on_connect

    while True:
        try:
            mqtt_client.connect(MQTT_BROKER, MQTT_PORT)
            break
        except:
            time.sleep(3)

    mqtt_client.loop_start()
    time.sleep(2)

    threading.Thread(target=simulate_attacked_plc3, daemon=True).start()
    threading.Thread(target=simulate_normal_plc, args=("plc1",), daemon=True).start()
    threading.Thread(target=simulate_normal_plc, args=("plc2",), daemon=True).start()
    threading.Thread(target=simulate_hmi, daemon=True).start()
    threading.Thread(target=simulate_mqtt_broker, daemon=True).start()

    print("🔥 Simulator running (PLC3 attacked, PLC1/2 normal, HMI active, MQTT broker logging)")
    while True:
        time.sleep(1)
