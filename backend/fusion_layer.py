"""
Production Fusion Layer for OT / ICS Security
BATADAL LogBERT (event sequences) + BATADAL Autoencoder (sensor signals)
"""

import numpy as np
from typing import Dict, List, Optional, Tuple
from datetime import datetime

from logbert_ics_ot import BatadalLogBERTDetector


# =====================================================
# FUSION DETECTOR
# =====================================================
class ProductionFusionDetector:
    def __init__(
        self,
        logbert_model_path: Optional[str],
        logbert_tokenizer_path: Optional[str],
        ae_model_path: Optional[str],
        fusion_weights: Tuple[float, float] = (0.3, 0.7),
        ae_baseline_mse: float = 0.02
    ):
        print("\n🔹 Initializing BATADAL Fusion Detector")

        self.logbert = None
        self.autoencoder = None
        self.ae_baseline_mse = ae_baseline_mse

        # -------------------------
        # Load BATADAL LogBERT
        # -------------------------
        if logbert_model_path and logbert_tokenizer_path:
            try:
                self.logbert = BatadalLogBERTDetector(
                    model_path=logbert_model_path,
                    tokenizer_path=logbert_tokenizer_path
                )
                print("✓ BATADAL LogBERT loaded")
            except Exception as e:
                print(f"✗ LogBERT load failed: {e}")
                self.logbert = None

        # -------------------------
        # Load Autoencoder
        # -------------------------
        if ae_model_path:
            try:
                from tensorflow.keras.models import load_model
                self.autoencoder = load_model(ae_model_path, compile=False)
                self.ae_input_dim = self.autoencoder.input_shape[-1]
                print(f"✓ Autoencoder loaded (features={self.ae_input_dim})")
            except Exception as e:
                print(f"✗ Autoencoder load failed: {e}")
                self.autoencoder = None

        # -------------------------
        # Normalize fusion weights
        # -------------------------
        self.logbert_weight, self.ae_weight = fusion_weights
        total = self.logbert_weight + self.ae_weight

        if total > 0:
            self.logbert_weight /= total
            self.ae_weight /= total
        else:
            self.logbert_weight = self.ae_weight = 0.5

        print(
            f"✓ Fusion weights → "
            f"LogBERT={self.logbert_weight:.2f}, "
            f"AE={self.ae_weight:.2f}"
        )

    # =====================================================
    # LOGBERT SCORE (SEQUENCE-BASED)
    # =====================================================
    def get_logbert_score(self, event_sequence: List[str]) -> float:
        if not self.logbert or not event_sequence:
            return 0.0

        try:
            result = self.logbert.detect_sequence(event_sequence)
            score = result["score"]
            threshold = result["threshold"]

            # Normalize: threshold == 1.0
            return score / threshold if threshold > 0 else score

        except Exception as e:
            print(f"LogBERT inference error: {e}")
            return 0.0

    # =====================================================
    # AUTOENCODER SCORE (BATADAL)
    # =====================================================
    def get_ae_score(self, sensor_data: np.ndarray) -> float:
        if not self.autoencoder or sensor_data is None:
            return 0.0

        try:
            if sensor_data.ndim == 1:
                sensor_data = sensor_data.reshape(1, -1)

            # Enforce feature size
            if sensor_data.shape[1] != self.ae_input_dim:
                padded = np.zeros((sensor_data.shape[0], self.ae_input_dim))
                padded[:, :min(sensor_data.shape[1], self.ae_input_dim)] = sensor_data[:, :self.ae_input_dim]
                sensor_data = padded

            reconstruction = self.autoencoder.predict(sensor_data, verbose=0)
            mse = np.mean((sensor_data - reconstruction) ** 2)

            score = mse / self.ae_baseline_mse
            return min(float(score), 5.0)

        except Exception as e:
            print(f"Autoencoder inference error: {e}")
            return 0.0

    # =====================================================
    # MAIN FUSION DETECTION
    # =====================================================
    def detect(
        self,
        event_sequence: Optional[List[str]] = None,
        sensor_data: Optional[np.ndarray] = None,
        fusion_threshold: float = 1.0
    ) -> Dict:
        event_sequence = event_sequence or []

        # -------------------------
        # LogBERT inference
        # -------------------------
        logbert_score = self.get_logbert_score(event_sequence)

        # -------------------------
        # Autoencoder inference
        # -------------------------
        ae_score = self.get_ae_score(sensor_data)

        # -------------------------
        # Fusion logic
        # -------------------------
        active_logbert = self.logbert is not None and len(event_sequence) > 0
        active_ae = self.autoencoder is not None and sensor_data is not None

        if active_logbert and active_ae:
            fused_score = (
                self.logbert_weight * logbert_score +
                self.ae_weight * ae_score
            )
        elif active_logbert:
            fused_score = logbert_score
        elif active_ae:
            fused_score = ae_score
        else:
            fused_score = 0.0

        # -------------------------
        # Severity mapping
        # -------------------------
        is_anomaly = fused_score >= fusion_threshold

        if fused_score >= 2.5:
            severity = "critical"
        elif fused_score >= 2.0:
            severity = "high"
        elif fused_score >= 1.5:
            severity = "medium"
        elif fused_score >= 1.0:
            severity = "low"
        else:
            severity = "normal"

        # Attribution
        if logbert_score >= 1.0 and ae_score >= 1.0:
            source = "both"
        elif logbert_score >= 1.0:
            source = "log_based"
        elif ae_score >= 1.0:
            source = "sensor_based"
        else:
            source = "none"

        return {
            "is_anomaly": is_anomaly,
            "severity": severity,
            "fused_score": round(fused_score, 4),
            "logbert_score": round(logbert_score, 4),
            "ae_score": round(ae_score, 4),
            "fusion_threshold": fusion_threshold,
            "detection_source": source,
            "events_analyzed": len(event_sequence),
            "has_sensor_data": sensor_data is not None,
            "timestamp": datetime.utcnow().isoformat()
        }

    # =====================================================
    # SCAN-BASED DETECTION (for network scanning)
    # =====================================================
    def detect_from_scan(
        self,
        scan_result: Dict,
        sensor_data: Optional[np.ndarray] = None
    ) -> Dict:
        """
        Analyze a network scan result for anomalies.
        Creates synthetic event sequence from scan data.
        """
        # Generate event sequence from scan result
        events = []
        ip = scan_result.get('ip', 'unknown')
        vendor = scan_result.get('vendor', 'unknown')
        
        # Add connection event
        events.append(f"SCAN_DISCOVERED ip={ip} vendor={vendor}")
        
        # Add service events
        all_services = scan_result.get('all_services', {})
        for port, services in all_services.items():
            for service in services:
                events.append(f"SERVICE_DETECTED ip={ip} port={port} service={service}")
        
        # Add port events
        ports = scan_result.get('ports', [])
        if len(ports) > 10:
            events.append(f"HIGH_PORT_COUNT ip={ip} count={len(ports)}")
        
        # Get base detection result and add device_ip
        result = self.detect(event_sequence=events, sensor_data=sensor_data)
        result['device_ip'] = ip
        return result

    # =====================================================
    # LOG-BASED DETECTION (for MQTT logs)
    # =====================================================
    def detect_from_logs(
        self,
        log_messages: List[str],
        sensor_data: Optional[np.ndarray] = None,
        fusion_threshold: float = 1.0
    ) -> Dict:
        """
        Analyze log events for anomalies.
        Includes keyword-based attack detection for known attack patterns.
        """
        result = self.detect(event_sequence=log_messages, sensor_data=sensor_data, fusion_threshold=fusion_threshold)
        
        # Keyword-based attack detection boost
        # Check if logs contain attack indicators
        attack_keywords = ['[ATTACK]', 'ATTACK', 'anomalous', 'unauthorized', 'injection', 'overflow', 'spike']
        normal_keywords = ['[NORMAL]', 'NORMAL', 'OK', 'successful', 'complete']
        
        attack_count = sum(1 for log in log_messages if any(kw.lower() in log.lower() for kw in attack_keywords))
        normal_count = sum(1 for log in log_messages if any(kw.lower() in log.lower() for kw in normal_keywords))
        
        # If majority of logs contain attack keywords, boost the score
        if len(log_messages) > 0:
            attack_ratio = attack_count / len(log_messages)
            if attack_ratio > 0.5:  # More than 50% attack logs
                # Boost score significantly for attack patterns
                boost = 1.0 + (attack_ratio * 0.5)  # Up to 1.5x boost
                result['fused_score'] = result['fused_score'] * boost
                result['is_anomaly'] = result['fused_score'] >= fusion_threshold
                result['detection_source'] = 'attack_keyword + ' + result['detection_source']
                
                # Re-evaluate severity
                if result['fused_score'] >= 2.5:
                    result['severity'] = "critical"
                elif result['fused_score'] >= 2.0:
                    result['severity'] = "high"
                elif result['fused_score'] >= 1.5:
                    result['severity'] = "medium"
        
        # Add confidence as percentage of threshold
        result['confidence'] = min(result['fused_score'] / fusion_threshold, 1.0) if fusion_threshold > 0 else 0.0
        return result

    # =====================================================
    # STATUS CHECK
    # =====================================================
    def get_status(self) -> Dict:
        """
        Return the status of loaded models.
        """
        return {
            "logbert_loaded": self.logbert is not None,
            "autoencoder_loaded": self.autoencoder is not None,
            "logbert_weight": self.logbert_weight,
            "ae_weight": self.ae_weight
        }
