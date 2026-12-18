import subprocess
import shlex

def run_nmap_scan(target_host):
    """
    Executes an unprivileged TCP Connect scan with strict timing and retries 
    to prevent hanging inside unprivileged Docker containers.
    """
    nmap_cmd = ["nmap", "-sT", "-Pn", "-T4", "--max-retries", "1", target_host]
    
    try:
        print(f"[*] Executing unprivileged TCP Connect scan on {target_host}...")
        result = subprocess.run(
            nmap_cmd, 
            capture_output=True, 
            text=True, 
            timeout=30
        )
        return result.stdout
    except subprocess.TimeoutExpired:
        print("[-] Nmap scan timed out.")
        return None
    except Exception as e:
        print(f"[-] Nmap execution error: {e}")
        return None
