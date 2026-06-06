"""
边缘数据库管理模块 - SQLite 本地特征库
用于存储联邦学习所需的降维流量特征，保护家庭隐私数据
"""

import sqlite3
import os
import threading
import json
from typing import List, Dict, Optional

import sys

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB_PATH = os.path.join(BASE_DIR, "edge_features.db")


class EdgeDB:
    """边缘特征数据库 - 本地 SQLite 存储"""

    def __init__(self):
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self._create_tables()

    def _create_tables(self):
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS traffic_features (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                    device_type TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    features_json TEXT,
                    is_anomaly INTEGER DEFAULT 0,
                    threat_type TEXT DEFAULT 'normal'
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS federated_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sync_time TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                    local_model_hash TEXT NOT NULL,
                    global_model_version TEXT NOT NULL,
                    feature_count INTEGER DEFAULT 0
                )
            """)
            self.conn.commit()

    def insert_feature(self, device_type: str, src_ip: str = "", dst_ip: str = "",
                       src_port: int = 0, dst_port: int = 0, protocol: str = "",
                       features_json: str = "{}", is_anomaly: int = 0, threat_type: str = "normal") -> int:
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                INSERT INTO traffic_features 
                (device_type, src_ip, dst_ip, src_port, dst_port, protocol, features_json, is_anomaly, threat_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (device_type, src_ip, dst_ip, src_port, dst_port, protocol, features_json, is_anomaly, threat_type))
            self.conn.commit()
            return cursor.lastrowid

    def get_all_features(self, limit: int = 100) -> List[Dict]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM traffic_features ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def get_anomaly_count(self) -> int:
        cursor = self.conn.cursor()
        cursor.execute("SELECT COUNT(*) as cnt FROM traffic_features WHERE is_anomaly = 1")
        return cursor.fetchone()["cnt"]

    def get_total_count(self) -> int:
        cursor = self.conn.cursor()
        cursor.execute("SELECT COUNT(*) as cnt FROM traffic_features")
        return cursor.fetchone()["cnt"]

    def get_feature_stats(self) -> Dict:
        return {
            "total_features": self.get_total_count(),
            "anomaly_count": self.get_anomaly_count(),
            "normal_count": self.get_total_count() - self.get_anomaly_count()
        }

    def insert_federated_log(self, local_model_hash: str, global_model_version: str, feature_count: int):
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                INSERT INTO federated_logs (local_model_hash, global_model_version, feature_count)
                VALUES (?, ?, ?)
            """, (local_model_hash, global_model_version, feature_count,))
            self.conn.commit()

    def get_latest_federated_log(self) -> Optional[Dict]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM federated_logs ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_recent_threats(self, limit: int = 10) -> List[Dict]:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM traffic_features 
            WHERE is_anomaly = 1 
            ORDER BY id DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def get_malicious_profile(self) -> Dict:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT features_json FROM traffic_features WHERE is_anomaly = 1
        """)
        rows = cursor.fetchall()
        
        profile = {}
        counts = {}
        for row in rows:
            try:
                features = json.loads(row["features_json"])
                for k, v in features.items():
                    if isinstance(v, (int, float)):
                        profile[k] = profile.get(k, 0.0) + float(v)
                        counts[k] = counts.get(k, 0) + 1
            except Exception:
                pass
                
        for k in profile:
            profile[k] = profile[k] / counts[k] if counts[k] > 0 else 0.0
            
        return profile

    def close(self):
        self.conn.close()

edge_db = EdgeDB()
