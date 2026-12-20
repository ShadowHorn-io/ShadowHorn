"""Shared, fork-safe MongoDB client pool for ShadowHorn backend modules."""

import os
import threading
from typing import Dict, Optional, Tuple
from pymongo import MongoClient

DEFAULT_MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")

_lock = threading.Lock()
_clients: Dict[Tuple[int, str], MongoClient] = {}


def get_mongo_client(mongo_uri: Optional[str] = None) -> MongoClient:
    """Return a shared MongoClient for the current process and URI.

    Keying by PID guarantees Gunicorn worker processes never reuse a client
    created in the parent process prior to fork().
    """
    uri = mongo_uri or os.environ.get("MONGO_URI", DEFAULT_MONGO_URI)
    key = (os.getpid(), uri)
    client = _clients.get(key)
    if client is not None:
        return client

    with _lock:
        client = _clients.get(key)
        if client is None:
            client = MongoClient(uri, serverSelectionTimeoutMS=5000)
            _clients[key] = client
        return client
