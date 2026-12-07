"""TraceCore 5G — Application Entrypoint.

Running `python app.py` launches the Spatial Brutalist Signal Intelligence web application
served by `server.py` (Starlette + Uvicorn) at http://127.0.0.1:8501.
"""

from server import app, run_server

if __name__ == "__main__":
    run_server()
