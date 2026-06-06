#!/usr/bin/env python3
from pathlib import Path
from datetime import datetime

log_dir = Path.home() / "pam-sim/logs"

print("=" * 50)
print(f"  PAM SIMULATION AUDIT REPORT")
print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 50)

# Credential Retrievals
access_log = log_dir / "access.log"
print("\n[Credential Retrievals] — Last 10 entries")
if access_log.exists():
    lines = access_log.read_text().strip().split('\n')
    for l in lines[-10:]:
        print(f"  {l}")
else:
    print("  No access.log found")

# Password Rotations
rotation_log = log_dir / "rotation.log"
print("\n[Password Rotations]")
if rotation_log.exists():
    lines = rotation_log.read_text().strip().split('\n')
    success = sum(1 for l in lines if 'SUCCESS' in l)
    failed  = sum(1 for l in lines if 'FAILED' in l)
    print(f"  SUCCESS: {success}  |  FAILED: {failed}")
    for l in lines[-5:]:
        print(f"  {l}")
else:
    print("  No rotation.log found")

# SSH Sessions
index_log = log_dir / "sessions/session-index.log"
print("\n[SSH Sessions]")
if index_log.exists():
    lines = index_log.read_text().strip().split('\n')
    starts = sum(1 for l in lines if 'SESSION_START' in l)
    print(f"  Total sessions recorded: {starts}")
    for l in lines[-5:]:
        print(f"  {l}")
else:
    print("  No session-index.log found")

# Ansible Rotations
ansible_log = log_dir / "ansible-rotation.log"
print("\n[Ansible Rotations]")
if ansible_log.exists():
    lines = ansible_log.read_text().strip().split('\n')
    success = sum(1 for l in lines if 'SUCCESS' in l)
    print(f"  SUCCESS: {success}")
    for l in lines[-5:]:
        print(f"  {l}")
else:
    print("  No ansible-rotation.log found")

print("\n" + "=" * 50)
