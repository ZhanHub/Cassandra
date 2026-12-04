import os
import time

try:
    import psutil
except ImportError:
    psutil = None


def _root_disk() -> str:
    return os.environ.get("SystemDrive", "C:") + "\\" if os.name == "nt" else "/"


def collect() -> dict:
    """Нагрузка устройства для пульса: CPU, память, диск, аптайм."""
    if psutil is None:
        return {}
    metrics = {
        "cpu_percent": psutil.cpu_percent(interval=0.5),
        "memory_percent": psutil.virtual_memory().percent,
        "process_count": len(psutil.pids()),
        "uptime_s": int(time.time() - psutil.boot_time()),
    }
    try:
        metrics["disk_percent"] = psutil.disk_usage(_root_disk()).percent
    except OSError:
        pass
    return metrics
