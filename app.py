import os
import sys
import argparse
import logging
import random
import socket
from pathlib import Path
from flask import Flask, jsonify, send_from_directory, request

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Security: Load secret keys from environment variables without logging them
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")

# Serve the smoke-test HTML at root
@app.route("/", methods=["GET"])
def serve_index():
    base_dir = Path(__file__).resolve().parent
    filename = "test_index.html"
    file_path = base_dir / filename
    if not file_path.is_file():
        logger.error(f"Smoke-test HTML file not found: {file_path}")
        return "Smoke-test HTML file not found.", 500
    try:
        return send_from_directory(base_dir, filename)
    except Exception as e:
        logger.exception("Failed to serve smoke-test HTML file.")
        return "Internal Server Error", 500

# Health check endpoint
@app.route("/api/health", methods=["GET"])
def health_check():
    response = {"status": "ok"}
    return jsonify(response), 200

def find_free_port():
    """Find a free port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]

def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask backend server.")
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Host IP to listen on (default: 0.0.0.0)"
    )
    parser.add_argument(
        "--port",
        type=int,
        help="Port number to listen on (default: env PREVIEW_SERVER_PORT or PORT or random free port)"
    )
    args, unknown = parser.parse_known_args()
    return args

def get_port_from_env():
    for env_var in ("PREVIEW_SERVER_PORT", "PORT"):
        port_str = os.getenv(env_var)
        if port_str:
            try:
                port = int(port_str)
                if 1 <= port <= 65535:
                    return port
                else:
                    logger.warning(f"Environment variable {env_var}={port_str} is out of valid port range.")
            except ValueError:
                logger.warning(f"Environment variable {env_var}={port_str} is not a valid integer.")
    return None

if __name__ == "__main__":
    args = parse_cli_args()
    host = args.host

    port = args.port
    if port is None:
        port = get_port_from_env()
    if port is None:
        port = find_free_port()
        logger.info(f"No port specified via CLI or environment; selected random free port {port}")

    logger.info(f"Starting Flask app on {host}:{port} (debug=False)")
    try:
        app.run(host=host, port=port, debug=False)
    except Exception as e:
        logger.exception("Failed to start Flask server.")
        sys.exit(1)