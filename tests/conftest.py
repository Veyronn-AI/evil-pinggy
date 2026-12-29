import os
import tempfile

os.environ.setdefault("PINGGY_MCP_STATE_DIR", tempfile.mkdtemp(prefix="pinggy-rt-test-"))
