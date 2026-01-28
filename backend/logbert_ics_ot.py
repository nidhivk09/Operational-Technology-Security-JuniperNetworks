"""
BATADAL-aligned LogBERT Inference Module
Used ONLY for inference (training already done in batadal_logbert_train.py)

This module matches the exact architecture from the training script:
- TransformerEncoder-based (not HuggingFace BERT)
- Simple tokenizer with vocab dict
- MAX_LEN=200, emb_dim=128, 3 encoder layers
"""

import torch
import torch.nn as nn
import numpy as np
import pickle
from typing import List, Dict


# ===============================
# Tokenizer (BATADAL-compatible)
# ===============================

class BatadalTokenizer:
    def __init__(self):
        self.token_to_id = {}
        self.id_to_token = {}
        self.next_id = 0

    def load(self, path: str):
        with open(path, "rb") as f:
            data = pickle.load(f)
        self.token_to_id = data["token_to_id"]
        self.id_to_token = data["id_to_token"]
        self.next_id = data["next_id"]

    def encode_sequence(self, events: List[str], max_len: int):
        """Encode event sequence to token IDs."""
        ids = [self.token_to_id.get(e, self.token_to_id.get("[UNK]", 2)) for e in events]

        if len(ids) < max_len:
            ids += [0] * (max_len - len(ids))  # PAD with 0
        else:
            ids = ids[:max_len]

        return ids


# ===============================
# LogBERT Model (TransformerEncoder-based)
# Matches training script architecture exactly
# ===============================

class LogBERT(nn.Module):
    def __init__(self, vocab_size, emb_dim=128):
        super().__init__()
        self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=emb_dim,
            nhead=4,
            dropout=0.3,
            batch_first=True
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=3)
        self.fc = nn.Linear(emb_dim, 2)

    def forward(self, x):
        h = self.emb(x)
        h = self.encoder(h)
        h = h.mean(dim=1)
        return self.fc(h)


# ===============================
# BATADAL LogBERT Detector
# ===============================

class BatadalLogBERTDetector:
    # Constants from training script
    MAX_LEN = 200
    EMB_DIM = 128
    THRESHOLD = 0.5  # Classification threshold
    
    def __init__(self, model_path: str, tokenizer_path: str, device=None):
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

        # Load tokenizer
        self.tokenizer = BatadalTokenizer()
        self.tokenizer.load(tokenizer_path)
        
        # Get vocab size from tokenizer
        vocab_size = len(self.tokenizer.token_to_id)

        # Load model state dict (raw state, not checkpoint with metadata)
        state_dict = torch.load(model_path, map_location=self.device)

        # Create model with architecture from training script
        self.model = LogBERT(
            vocab_size=vocab_size,
            emb_dim=self.EMB_DIM
        ).to(self.device)

        self.model.load_state_dict(state_dict)
        self.model.eval()
        print(f"✓ LogBERT loaded (vocab_size={vocab_size}, max_len={self.MAX_LEN})")

    # -------------------------------
    # CORE DETECTION FUNCTION
    # -------------------------------
    def detect_sequence(self, event_sequence: List[str]) -> Dict:
        """
        Detect anomalies in event sequence.
        Returns class probabilities from softmax output.
        Class 0 = Normal, Class 1 = Attack
        """
        ids = self.tokenizer.encode_sequence(event_sequence, self.MAX_LEN)

        ids_tensor = torch.tensor([ids]).to(self.device)

        with torch.no_grad():
            logits = self.model(ids_tensor)  # Shape: (1, 2)
            probs = torch.softmax(logits, dim=1)
            attack_prob = probs[0, 1].item()  # Probability of class 1 (attack)

        # Score is the attack probability (0-1 range)
        # Threshold is 0.5 for binary classification
        is_anomaly = attack_prob > self.THRESHOLD

        return {
            "score": attack_prob,
            "threshold": self.THRESHOLD,
            "is_anomaly": is_anomaly,
            "confidence": abs(attack_prob - self.THRESHOLD),
        }
