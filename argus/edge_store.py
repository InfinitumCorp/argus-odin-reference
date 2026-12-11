import json
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Any

from argus.secure_store import load_master_key, read_json, write_json


class EdgeStore:
    """Edge picture/provenance store. Files are inf512-v1 encrypted at rest
    whenever INF512_MASTER_KEY is configured; otherwise plaintext, as before."""

    def __init__(self, store_dir="edge_store", master_key=None):
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.pending = []
        if master_key is None:
            try:
                master_key = load_master_key()
            except ValueError:
                master_key = None  # write_json/read_json report bad key material
        self.master_key = master_key

    def save_picture(self, picture):
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        p = write_json(
            self.store_dir / f"picture_{ts}.json", picture,
            master=self.master_key, purpose="pictures",
            record_id=f"picture_{ts}",
        )
        self.pending.append(str(p))
        return str(p)

    def save_provenance(self, records):
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        p = write_json(
            self.store_dir / f"provenance_{ts}.json",
            {"ledger": "private_firmament", "records": records},
            master=self.master_key, purpose="provenance",
            record_id=f"provenance_{ts}",
        )
        self.pending.append(str(p))
        return str(p)

    def load_picture(self, path):
        return read_json(path, master=self.master_key, purpose="pictures")

    def load_provenance(self, path):
        return read_json(path, master=self.master_key, purpose="provenance")

    def simulate_mesh_sync(self):
        n = len(self.pending)
        self.pending.clear()
        return {"items_synced": n, "via": "ÆTHER mesh"}
