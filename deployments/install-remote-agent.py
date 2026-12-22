#!/usr/bin/env python3
"""Verify and install a signed remote agent companion without enabling services."""
import importlib.util
from pathlib import Path
import sys

# Reuse the closed member, signature, bounded decompression and protected
# atomic publication code. Both scripts must come from a trusted checkout.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("companion", Path(__file__).with_name("install-software-tools.py"))
companion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(companion)
companion.ROOT = Path("/opt/conflux-agent")
companion.ASSET_KEY = "remote_agents"
companion.ASSET_PREFIX = "conflux-remote-agent"
companion.LABEL = "remote agent"
companion.MODES = {"conflux-agent": 0o755, "conflux-agent.service": 0o644, "agent.env.example": 0o644}

if __name__ == "__main__":
    companion.main()
