import os
import pickle
import yaml
import subprocess
import shlex

# --- TEST CASE 1: Same Line Multi-Vulnerability ---
# Deduplication Expectation: 
# If tools report multiple issues on the exact same line (e.g. Bandit finds exec, Semgrep finds exec),
# they should definitely be deduplicated.
# If they find DIFFERENT issues on the same line (e.g. exec AND os.system), they might be kept separate.

def dangerous_one_liner(user_input):
    # Vulnerability: exec (Code Injection) AND os.system (Command Injection) on one line
    exec(user_input); os.system(user_input) 

# --- TEST CASE 2: Insecure Deserialization (Cluster) ---
# Deduplication Expectation: Similar to the crypto example, these should be grouped 
# if they are close together, as "Unsafe Deserialization".

def load_config(data):
    # Vulnerability: pickle
    obj1 = pickle.loads(data)
    
    # Vulnerability: yaml unsafe load
    obj2 = yaml.load(data, Loader=yaml.Loader)
    
    return obj1, obj2

# --- TEST CASE 3: Path Traversal (Logic Variations) ---
# Deduplication Expectation: These are the same CWE (22) but different sinks (open vs remove).
# They are close enough that they might be grouped. (TESTED: Not found by any tool yet.)

def file_manager(filename):
    base_dir = "/var/www/uploads"
    
    # Vulnerability: Path traversal in open
    with open(os.path.join(base_dir, filename), 'r') as f:
        print(f.read())

    # Vulnerability: Path traversal in remove
    # This is technically a different operation (delete vs read) but same root cause.
    os.remove(os.path.join(base_dir, filename))

# --- TEST CASE 4: Command Injection with Shlex (False Positive/Negative check) ---
# Some tools might flag the first one but not the second, or vice versa.

def run_command(cmd_input):
    # Vulnerability: subprocess with shell=True
    subprocess.call(f"echo {cmd_input}", shell=True)

    # Safe: subprocess with shell=False and shlex (might still be flagged by aggressive tools)
    args = shlex.split(f"echo {cmd_input}")
    subprocess.call(args, shell=False)
