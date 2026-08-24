import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# --- API Keys ---
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
PINECONE_API_KEY = os.getenv("PINECONE_API_KEY")

# --- Pinecone Configuration ---
PINECONE_ENVIRONMENT = os.getenv("PINECONE_ENVIRONMENT", "us-east-1")
PINECONE_INDEX_NAME = os.getenv("PINECONE_INDEX_NAME", "bot-meta-buffer")

# --- LLM Model Configuration ---
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "google")
GOOGLE_MODEL = os.getenv("GOOGLE_MODEL", "gemini-2.0-flash")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "deepseek-r1:7b")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-large")

SSH_HOST = os.getenv("SSH_HOST", "127.0.0.1")
SSH_PORT = int(os.getenv("SSH_PORT", 22))
SSH_USER = os.getenv("SSH_USER", "kali")
SSH_PASS = os.getenv("SSH_PASS", "kali")

# --- Pipeline Configuration ---
TARGET_NAME = os.getenv("TARGET_NAME", "apache")
OUTPUT_ROOT = os.getenv("OUTPUT_ROOT", "output")
META_BUFFER_PATH = os.getenv("META_BUFFER_PATH", "detection_thought_base.txt")

# --- Function to get model configuration ---
def get_model_config(provider_key: str):
    provider = provider_key.lower()
    if provider in ("google", "gemini"):
        return {
            "provider": "google",
            "model": GOOGLE_MODEL,
            "api_key": GOOGLE_API_KEY
        }
    elif provider == "openai":
        return {
            "provider": "openai",
            "model": OPENAI_MODEL,
            "api_key": OPENAI_API_KEY
        }
    elif provider == "ollama":
        return {
            "provider": "ollama",
            "model": OLLAMA_MODEL,
            "base_url": OLLAMA_BASE_URL
        }
    else:
        # Default to the main provider if the key is not specific
        if LLM_PROVIDER == "google":
            return get_model_config("google")
        elif LLM_PROVIDER == "ollama":
            return get_model_config("ollama")
        else:
            return get_model_config("openai")

