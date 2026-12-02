# =============================================================================
# src/api/main.py - Entry point FastAPI cho SIEM API (Giai đoạn 3)
# Chạy: uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000
# =============================================================================

import os

from src.api.routes import app

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "src.api.main:app",
        host="0.0.0.0",
        port=int(os.getenv("API_PORT", "8000")),
        reload=True,
    )
