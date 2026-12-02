#!/usr/bin/env python3
import socket
import os
import subprocess
import re
import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import platform
from osint import analyze_url, breach_lookup, print_url_report, print_breach_report, phone_osint_lookup, print_phone_osint_report
from ai_core import analyze_file as ai_analyze_file, run_chat as ai_run_chat
from ai_core.client import OllamaError
from ai_core import GhostSecOrchestrator, OrchestrationError, ToolContext
from ai_core.client import OllamaClient
from ai_core.integrations import MAX_PORT_RANGE
from ai_core.targets import normalize_target
from ghostsec_engine.agent_loop import run_agentic_assessment
from ghostsec_engine.registry import build_full_registry
from ghostsec_engine.storage import create_session, complete_session, list_sessions, get_session
from ghostsec_engine.export import export_session
from ghostsec_engine.tools import ScannerExecutionError, run_strix

# Attempt to load colorama for hacker-style colored terminal output
try:
    import colorama
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    print("[!] Colorama not installed. Run 'pip install colorama' for colored output.")
    # Fallback to empty strings if colorama is missing
    class DummyColor:
        def __getattr__(self, name):
            return ""
    Fore = DummyColor()
    Style = DummyColor()

def print_banner():
    """Print the GhostSec ASCII banner."""
    logo = [
        "   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗███████╗███████╗ ██████╗",
        "  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔════╝",
        "  ██║  ███╗███████║██║   ██║███████╗   ██║   ███████╗█████╗  ██║",
        "  ██║   ██║██╔══██║██║   ██║╚════██║   ██║   ╚════██║██╔══╝  ██║",
        "  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   ███████║███████╗╚██████╗",
        "   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝╚══════╝ ╚═════╝",
    ]
    print(f"{Fore.GREEN}{Style.BRIGHT}")
    print("/" * 70)
    for line in logo:
        print(line)
    print("/" * 70)
    print(f"{Fore.CYAN}{Style.BRIGHT}                 // SCAN // ANALYZE // SECURE //{Style.RESET_ALL}")
    print(f"{Fore.GREEN}  [*] Python Cybersecurity Automation Tool")
    print(f"  [*] By: zenyxsa{Style.RESET_ALL}")
def save_results(tool_name, data, filename):
    """Saves output to either a .txt or .json file."""
    try:
        is_json = filename.lower().endswith('.json')
        mode = 'w' if is_json else 'a'
        
        with open(filename, mode) as f:
            if is_json:
                output = {
                    'tool': tool_name,
                    'timestamp': str(datetime.now()),
                    'data': data
                }
                json.dump(output, f, indent=4)
            else:
                f.write(f"\n--- {tool_name} Results [{datetime.now()}] ---\n")
                if isinstance(data, dict):
                    for k, v in data.items():
                        f.write(f"{k}: {v}\n")
                elif isinstance(data, list):
                    for item in data:
                        f.write(f"{item}\n")
                        
        print(f"{Fore.GREEN}[+] Results successfully saved to {filename}{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to save results: {e}{Style.RESET_ALL}")

def check_host_up(target_ip):
    """Uses subprocess to ping the target and verify if it's reachable."""
    print(f"{Fore.CYAN}[i] Pinging {target_ip} to check if host is up...{Style.RESET_ALL}")
    # Adjust ping command based on the operating system
    if platform.system().lower() == 'windows':
        cmd = ['ping', '-n', '1', '-w', '1000', target_ip]
    else:
        cmd = ['ping', '-c', '1', '-W', '1', target_ip]
        
    try:
        output = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2, shell=False, check=False)
        return output.returncode == 0
    except Exception:
        return False

def port_scanner(target, start_port, end_port, save_file=None):
    """Scan a bounded TCP port range with a fixed-size worker pool."""
    target = normalize_target(target)
    if (
        isinstance(start_port, bool)
        or isinstance(end_port, bool)
        or not isinstance(start_port, int)
        or not isinstance(end_port, int)
    ):
        raise ValueError("Port numbers must be integers.")
    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
        raise ValueError("Ports must be between 1 and 65535.")
    if end_port < start_port:
        raise ValueError("End port must be greater than or equal to start port.")
    port_count = end_port - start_port + 1
    if port_count > MAX_PORT_RANGE:
        raise ValueError("A scan is limited to {} ports.".format(MAX_PORT_RANGE))

    print(f"\n{Fore.YELLOW}[*] Starting Port Scan on {target} ({start_port}-{end_port})...{Style.RESET_ALL}")

    try:
        resolved = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        print(f"{Fore.RED}[!] Invalid target hostname/IP.{Style.RESET_ALL}")
        return None

    addresses = [
        item for item in resolved
        if item[0] in (socket.AF_INET, socket.AF_INET6)
    ]
    if not addresses:
        print(f"{Fore.RED}[!] Target did not resolve to a usable IP address.{Style.RESET_ALL}")
        return None

    target_ip = addresses[0][4][0]
    print(f"{Fore.CYAN}[i] Target IP resolved: {target_ip}{Style.RESET_ALL}")

    if not check_host_up(target_ip):
        print(f"{Fore.YELLOW}[-] Host seems down or is blocking ping packets. Proceeding anyway...{Style.RESET_ALL}")
    else:
        print(f"{Fore.GREEN}[+] Host is UP.{Style.RESET_ALL}")

    def scan_port(port):
        for family, socktype, proto, _, sockaddr in addresses:
            if family == socket.AF_INET:
                address = (sockaddr[0], port)
            else:
                address = (sockaddr[0], port, sockaddr[2], sockaddr[3])
            try:
                with socket.socket(family, socktype, proto) as connection:
                    connection.settimeout(0.5)
                    if connection.connect_ex(address) == 0:
                        return port
            except OSError:
                continue
        return None

    open_ports = []
    sys.stdout.write(f"{Fore.CYAN}[*] Scanning: ")
    sys.stdout.flush()

    with ThreadPoolExecutor(max_workers=min(128, port_count)) as executor:
        for index, result in enumerate(
            executor.map(scan_port, range(start_port, end_port + 1)),
            start=1,
        ):
            if result is not None:
                open_ports.append(result)
            if index % 20 == 0:
                sys.stdout.write(".")
                sys.stdout.flush()

    open_ports.sort()
    print(f"\n\n{Fore.GREEN}[+] Port Scan Complete!{Style.RESET_ALL}")

    if open_ports:
        for port in open_ports:
            print(f"{Fore.GREEN}[+] Port {port} is OPEN{Style.RESET_ALL}")
    else:
        print(f"{Fore.YELLOW}[-] No open ports found in the specified range.{Style.RESET_ALL}")

    if save_file:
        save_results("Port Scan", {'target': target, 'open_ports': open_ports}, save_file)

    return {
        "target": target,
        "resolved_ip": target_ip,
        "open_ports": open_ports,
        "scanned_range": {"start": start_port, "end": end_port},
    }

def subdomain_finder(domain, wordlist_file=None, save_file=None):
    """Finds subdomains by appending common words to the target domain and resolving."""
    domain = normalize_target(domain, require_dot=True)
    print(f"\n{Fore.YELLOW}[*] Starting Subdomain Finder for: {domain}{Style.RESET_ALL}")
    valid_subdomains = []
    
    # Minimal predefined list for quick scans
    words = ['www', 'mail', 'ftp', 'm', 'blog', 'dev', 'admin', 'test', 'api', 'portal', 'stage']
    
    if wordlist_file:
        try:
            with open(wordlist_file, 'r') as f:
                words = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"{Fore.RED}[!] Wordlist file '{wordlist_file}' not found. Defaulting to built-in list.{Style.RESET_ALL}")
    
    print(f"{Fore.CYAN}[*] Testing {len(words)} potential subdomains...{Style.RESET_ALL}")
    
    for word in words:
        target = f"{word}.{domain}"
        sys.stdout.write(f"\rTesting: {target}" + " " * 20)
        sys.stdout.flush()
        try:
            ip = socket.gethostbyname(target)
            print(f"\r{Fore.GREEN}[+] Discovered: {target} -> {ip}{Style.RESET_ALL}" + " " * 10)
            valid_subdomains.append({'subdomain': target, 'ip': ip})
        except socket.gaierror:
            pass

    print() # Formatting newline
    if not valid_subdomains:
        print(f"{Fore.YELLOW}[-] No subdomains were discovered.{Style.RESET_ALL}")

    if save_file:
        save_results("Subdomain Finder", {'domain': domain, 'subdomains': valid_subdomains}, save_file)

    return {
        "domain": domain,
        "subdomains": valid_subdomains,
        "count": len(valid_subdomains),
    }


def password_strength(password):
    """Evaluates password strength based on length and character sets using RegEx."""
    print(f"\n{Fore.YELLOW}[*] Evaluating Password Strength...{Style.RESET_ALL}")
    
    score = 0
    feedback = []
    
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Increase length to at least 8 characters.")
        
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Include uppercase letters (A-Z).")
        
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Include lowercase letters (a-z).")
        
    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Include numbers (0-9).")
        
    if re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password):
        score += 1
    else:
        feedback.append("Include special characters (e.g. !@#$%).")

    print(f"{Fore.CYAN}Total Score: {score}/5{Style.RESET_ALL}")
    
    if score >= 4:
        print(f"{Fore.GREEN}[+] STRENGTH: Strong{Style.RESET_ALL}")
    elif score == 3:
        print(f"{Fore.YELLOW}[~] STRENGTH: Moderate{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}[!] STRENGTH: Weak{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Suggestions to improve:{Style.RESET_ALL}")
        for error in feedback:
            print(f"  - {error}")

def get_processor():
    if platform.system() == "Linux":
        try:
            with open("/proc/cpuinfo", "r") as cpuinfo:
                for line in cpuinfo:
                    if line.startswith(("model name", "Hardware")):
                        return line.split(":", 1)[1].strip()
        except (OSError, IndexError):
            pass
    return platform.processor() or "Unknown"

def system_info(save_file=None):
    """Gathers OS and network information of the currently running machine."""
    print(f"\n{Fore.YELLOW}[*] Gathering Target System Information...{Style.RESET_ALL}")
    
    try:
        info = {
            'Operating System': platform.system(),
            'OS Release': platform.release(),
            'OS Version': platform.version(),
            'Architecture': platform.machine(),
            'Processor': get_processor(),
            'Python Version': platform.python_version(),
            'Hostname': socket.gethostname(),
            'Local IP Address': socket.gethostbyname(socket.gethostname()),
        }
        
        for key, value in info.items():
            print(f"{Fore.CYAN}{key}: {Style.RESET_ALL}{value}")
            
        if save_file:
            save_results("System Information", info, save_file)
            
    except Exception as e:
        print(f"{Fore.RED}[!] Error gathering system info: {e}{Style.RESET_ALL}")

def log_analyzer(log_file, save_file=None):
    """Parses a text log file and flags lines matching suspicious keywords."""
    print(f"\n{Fore.YELLOW}[*] Analyzing Logs from: {log_file}{Style.RESET_ALL}")
    
    keywords = ["failed", "error", "unauthorized", "critical", "denied", "exception", "malicious"]
    suspicious_lines = []
    
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            
        print(f"{Fore.CYAN}[i] Total lines analyzed: {len(lines)}{Style.RESET_ALL}")
        
        for num, line in enumerate(lines, 1):
            line_lower = line.lower()
            for kw in keywords:
                if kw in line_lower:
                    suspicious_lines.append(f"Line {num} [{kw.upper()}]: {line.strip()}")
                    break
                    
        if suspicious_lines:
            print(f"{Fore.RED}[!] Discovered {len(suspicious_lines)} potential security incidents:{Style.RESET_ALL}")
            # Limit output to 15 to avoid console flooding
            for entry in suspicious_lines[:15]:
                print(entry)
            if len(suspicious_lines) > 15:
                print(f"... and {len(suspicious_lines) - 15} more records.")
        else:
            print(f"{Fore.GREEN}[+] Log appears clean. No suspicious entries matched.{Style.RESET_ALL}")
            
        if save_file:
            save_results("Log Analyzer", {'log_file': log_file, 'findings': suspicious_lines}, save_file)

    except FileNotFoundError:
        print(f"{Fore.RED}[!] Could not locate log file '{log_file}'.{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Error reading log file: {e}{Style.RESET_ALL}")

def interactive_menu():
    """Provides a Hacker-style CLI loop if arguments are omitted."""
    while True:
        # Clear terminal screen
        os.system('cls' if os.name == 'nt' else 'clear')
        print_banner()
        print(f"{Fore.CYAN}[ Interactive Mode ]{Style.RESET_ALL}\n")
        print("  1) Port Scanner")
        print("  2) Subdomain Finder")
        print("  3) Password Strength Checker")
        print("  4) System Information Gatherer")
        print("  5) Simple Log Analyzer")
        print("  6) URL Risk Detector")
        print("  7) Breach Exposure OSINT")
        print("  8) Phone Number OSINT")
        print("  9) GhostSec Local AI Analyst")
        print(" 10) AI Security Assessment")
        print(" 11) Strix AI Pentesting (External)")
        print(" 12) Assessment History")
        print(" 13) View Saved Report")
        print(" 14) Export Assessment Report")
        print("  0) Exit\n")
        
        choice = input(f"{Fore.RED}zenyxsa@arch{Style.RESET_ALL}:{Fore.BLUE}~{Style.RESET_ALL}# ").strip()
        
        if choice == '1':
            target = input("Enter target IP or hostname (e.g. 192.168.1.1): ").strip()
            try:
                start = int(input("Start port (default 1) [Press Enter]: ") or 1)
                end = int(input("End port (default 1024) [Press Enter]: ") or 1024)
                save_prompt = input("Save results to file? (leave empty to skip): ").strip()
                port_scanner(target, start, end, save_prompt if save_prompt else None)
            except ValueError:
                print(f"{Fore.RED}[!] Invalid port number.{Style.RESET_ALL}")
                
        elif choice == '2':
            domain = input("Enter target domain (e.g. example.com): ").strip()
            wordlist = input("Wordlist path (leave empty for default): ").strip()
            save_prompt = input("Save results to file? (leave empty to skip): ").strip()
            subdomain_finder(domain, wordlist if wordlist else None, save_prompt if save_prompt else None)
            
        elif choice == '3':
            import getpass
            password = getpass.getpass("Enter password to evaluate (input hidden): ")
            password_strength(password)
            
        elif choice == '4':
            save_prompt = input("Save results to file? (leave empty to skip): ").strip()
            system_info(save_prompt if save_prompt else None)
            
        elif choice == '5':
            logfile = input("Enter absolute or relative path to log file: ").strip()
            save_prompt = input("Save results to file? (leave empty to skip): ").strip()
            log_analyzer(logfile, save_prompt if save_prompt else None)
            
        elif choice == '6':
            target_url = input("Enter URL to analyze: ").strip()
            result = analyze_url(target_url)
            print_url_report(result)
            save_prompt = input("Save report to file? (leave empty to skip): ").strip()
            if save_prompt:
                save_results("URL Risk Detector", result, save_prompt)

        elif choice == '7':
            account = input("Enter email/account identifier to check: ").strip()
            result = breach_lookup(account)
            print_breach_report(result)
            save_prompt = input("Save report to file? (leave empty to skip): ").strip()
            if save_prompt:
                save_results("Breach Exposure OSINT", result, save_prompt)

        elif choice == '8':
            phone = input("Enter phone number (e.g. +91 9876543210): ").strip()
            try:
                result = phone_osint_lookup(phone)
                print_phone_osint_report(result)
                save_prompt = input("Save report to file? (leave empty to skip): ").strip()
                if save_prompt:
                    save_results("Phone Number OSINT", result, save_prompt)
            except (ValueError, RuntimeError) as exc:
                print(f"{Fore.RED}[!] {exc}{Style.RESET_ALL}")

        elif choice == '9':
            print("\n[ GhostSec Local AI Analyst ]")
            print("  1) Chat with local model")
            print("  2) Analyze an existing JSON/text/log report")
            ai_choice = input("Select option: ").strip()
            try:
                if ai_choice == '1':
                    ai_run_chat()
                elif ai_choice == '2':
                    report_path = input("Report file path: ").strip()
                    print("\n" + ai_analyze_file(report_path))
                else:
                    print("Unknown AI option.")
            except (OllamaError, OSError, ValueError) as exc:
                print(f"{Fore.RED}[!] AI error: {exc}{Style.RESET_ALL}")

        elif choice == "10":
            print()
            print("[ GhostSec AI Security Assessment ]")
            request = input("Assessment objective: ").strip()
            target_text = input("Authorized IPs/hostnames (comma-separated): ").strip()
            targets = tuple(dict.fromkeys(
                part.strip() for part in target_text.split(",") if part.strip()
            ))

            if not request or not targets:
                print("[!] An objective and at least one authorized target are required.")
            else:
                print("[!] Only authorize systems you own or have permission to test.")
                try:
                    run_ai_assessment(request, targets)
                except (OllamaError, OrchestrationError, OSError, ValueError, RuntimeError) as exc:
                    print(f"{Fore.RED}[!] Assessment error: {exc}{Style.RESET_ALL}")

        elif choice == "11":
            target = input("Enter target URL, domain, IP, or local path: ").strip()
            scan_mode = input("Scan mode (quick/standard/deep, leave empty for default): ").strip().lower() or None
            if scan_mode is not None and scan_mode not in ("quick", "standard", "deep"):
                print(f"{Fore.RED}[!] Invalid scan mode. Choose quick, standard, or deep.{Style.RESET_ALL}")
                input(f"\n{Fore.CYAN}Press [ENTER] to return to the main menu...{Style.RESET_ALL}")
                continue
            instruction = input("Custom instruction (leave empty to skip): ").strip() or None
            confirm = input(f"Confirm you are authorized to assess '{target}' with Strix? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print(f"{Fore.YELLOW}[!] Strix assessment cancelled.{Style.RESET_ALL}")
            else:
                save_prompt = input("Save results to file? (leave empty to skip): ").strip() or None
                try:
                    run_strix_assessment(
                        target,
                        scan_mode=scan_mode,
                        instruction=instruction,
                        output_file=save_prompt,
                    )
                except (ValueError, ScannerExecutionError) as exc:
                    print(f"{Fore.RED}[!] Strix error: {exc}{Style.RESET_ALL}")

        elif choice == "12":
            try:
                raw_limit = input("Number of recent sessions [20]: ").strip()
                limit = int(raw_limit) if raw_limit else 20
                show_assessment_history(limit)
            except (OSError, ValueError) as exc:
                print(f"{Fore.RED}[!] History error: {exc}{Style.RESET_ALL}")

        elif choice == "13":
            try:
                session_id = int(input("Assessment session ID: ").strip())
                if session_id < 1:
                    raise ValueError("Session ID must be positive.")
                show_saved_assessment_report(session_id)
            except (OSError, ValueError) as exc:
                print(f"{Fore.RED}[!] Report error: {exc}{Style.RESET_ALL}")

        elif choice == "14":
            try:
                session_id = int(input("Assessment session ID: ").strip())
                if session_id < 1:
                    raise ValueError("Session ID must be positive.")
                export_format = input("Format (html/pdf/both) [html]: ").strip().lower() or "html"
                if export_format not in ("html", "pdf", "both"):
                    raise ValueError("Choose html, pdf, or both.")
                output_dir = input("Output directory [reports]: ").strip() or "reports"
                outputs = export_session(
                    session_id,
                    output_dir=output_dir,
                    format=export_format,
                )
                for kind, output_path in outputs.items():
                    print(f"[+] {kind.upper()} report saved: {output_path}")
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"{Fore.RED}[!] Export error: {exc}{Style.RESET_ALL}")

        elif choice == '0':
            print(f"\n{Fore.GREEN}[*] Shutting down. Stay stealthy!{Style.RESET_ALL}")
            sys.exit(0)
            
        else:
            print(f"{Fore.RED}[!] Command not recognized.{Style.RESET_ALL}")
            
        input(f"\n{Fore.CYAN}Press [ENTER] to return to the main menu...{Style.RESET_ALL}")

def run_strix_assessment(target, scan_mode=None, instruction=None, output_file=None, timeout=1800):
    """Run the external Strix CLI on an authorized target and optionally save output."""
    print(f"\n{Fore.CYAN}[*] Running Strix assessment on: {target}{Style.RESET_ALL}")
    stream = output_file is None
    output = run_strix(
        target,
        scan_mode=scan_mode,
        instruction=instruction,
        timeout=timeout,
        stream=stream,
    )
    if output:
        print(output)
    if output_file:
        save_results("Strix AI Pentesting", output, output_file)
    return output


def run_ai_assessment(request, authorized_targets, model=None):
    print("\n[GHOSTSEC AI] Initializing multi-round assessment...")
    client = OllamaClient(model=model)
    registry = build_full_registry(port_scanner, subdomain_finder)
    orchestrator = GhostSecOrchestrator(client=client, registry=registry)

    if isinstance(authorized_targets, (str, bytes)):
        raise ValueError("Authorized targets must be a sequence of hostnames or IP addresses.")
    try:
        authorized_targets = tuple(dict.fromkeys(
            normalize_target(target) for target in authorized_targets
        ))
    except TypeError as exc:
        raise ValueError("Authorized targets must be a sequence of hostnames or IP addresses.") from exc
    if not authorized_targets:
        raise ValueError("Explicit authorized targets are required.")
    session_id = create_session(target=authorized_targets[0], objective=request, authorized_targets=authorized_targets)
    print("[GHOSTSEC] Assessment history session: " + str(session_id))

    try:
        assessment = run_agentic_assessment(orchestrator=orchestrator, objective=request, authorized_targets=authorized_targets, session_id=session_id)
    except Exception as exc:
        complete_session(session_id=session_id, status="failed", report="Assessment failed before a final report was generated.", summary=str(exc)[:2000])
        raise

    print()
    print("=" * 58)
    print("GHOSTSEC AI - FINAL SECURITY ASSESSMENT")
    print("=" * 58)
    print("Session ID: " + str(session_id))
    print("Status: " + str(assessment["status"]))
    print("Rounds completed: " + str(assessment["rounds_completed"]))
    print()
    print(assessment["report"])
    print()


def show_assessment_history(limit=20):
    sessions = list_sessions(limit=limit)
    print("\nGHOSTSEC ASSESSMENT HISTORY")
    print("=" * 80)
    if not sessions:
        print("No assessment sessions found.")
        return
    print("{:<6} {:<18} {:<10} {:<28} {}".format(
        "ID", "STATUS", "RISK", "TARGET", "STARTED"
    ))
    for row in sessions:
        print("{:<6} {:<18} {:<10} {:<28} {}".format(
            row["id"], row.get("status") or "-",
            row.get("risk_level") or "-", str(row.get("target") or "-")[:28],
            str(row.get("started_at") or "")[:19],
        ))
        print("       Objective: " + str(row.get("objective") or "")[:120])


def show_saved_assessment_report(session_id):
    session = get_session(session_id)
    if session is None:
        raise ValueError("Assessment session {} was not found.".format(session_id))
    print("\nGHOSTSEC SAVED ASSESSMENT")
    print("=" * 68)
    for label, key in (("Session ID", "id"), ("Status", "status"),
                       ("Target", "target"), ("Started", "started_at"),
                       ("Completed", "completed_at"), ("Risk", "risk_level"),
                       ("Objective", "objective")):
        print("{}: {}".format(label, session.get(key) or "-"))
    print("Authorized scope: " + ", ".join(session.get("authorized_targets") or []))
    print("\nFINAL SECURITY REPORT")
    print("-" * 68)
    print(session.get("report") or "No final report has been saved.")
    for item in session.get("tool_results") or []:
        state = "SUCCESS" if item.get("ok") else "FAILED"
        print("Round {} | {} | {}".format(
            item.get("round_number"), item.get("tool_name"), state
        ))
    for item in session.get("findings") or []:
        print("[{}] {}".format(item.get("severity") or "unknown",
                               item.get("name") or "Unnamed finding"))
    for item in session.get("fixes") or []:
        print("Remediation: " + str(item.get("remediation") or "-"))


def main():
    parser = argparse.ArgumentParser(description="GhostSec - Python Cybersecurity Automation Tool")
    parser.add_argument('-i', '--interactive', action='store_true', help='Open Interactive Hacker CLI Menu')
    
    subparsers = parser.add_subparsers(dest='command', help='Available Tools')
    
    # 1. Port Scanner
    scan_parser = subparsers.add_parser('scan', help='Port Scanner Module')
    scan_parser.add_argument('target', help='Target IP address or hostname')
    scan_parser.add_argument('-s', '--start', type=int, default=1, help='Start port (default: 1)')
    scan_parser.add_argument('-e', '--end', type=int, default=1024, help='End port (default: 1024)')
    scan_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')

    # 2. Subdomain Finder
    sub_parser = subparsers.add_parser('subdomain', help='Subdomain Finder Module')
    sub_parser.add_argument('domain', help='Target domain (e.g., example.com)')
    sub_parser.add_argument('-w', '--wordlist', help='Custom dictionary wordlist file path')
    sub_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')

    # 3. Password Strength
    pass_parser = subparsers.add_parser('passwd', help='Password Strength Checker')
    pass_parser.add_argument('password', help='Password string to evaluate')

    # 4. System Information
    info_parser = subparsers.add_parser('sysinfo', help='System Information Gatherer Module')
    info_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')

    # 5. Log Analyzer
    log_parser = subparsers.add_parser('log', help='Simple Log Analyzer Module')
    log_parser.add_argument('file', help='Target log file to analyze (.txt, .log)')
    log_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')
    # 6. URL Risk Detector
    url_parser = subparsers.add_parser('url', help='URL safety and reputation analysis')
    url_parser.add_argument('url', help='URL to analyze')
    url_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')
    url_parser.add_argument('--no-urlhaus', action='store_true', help='Skip URLhaus reputation check')

    # 7. Breach Exposure OSINT
    breach_parser = subparsers.add_parser('breach', help='Check public breach exposure metadata')
    breach_parser.add_argument('account', help='Email/account identifier')
    breach_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')


    # 8. Phone Number OSINT
    phone_parser = subparsers.add_parser('phone', help='Phone number OSINT')
    phone_parser.add_argument('number', help='Phone number, preferably with country code')
    phone_parser.add_argument('--region', default='IN', help='Default region when +country code is omitted')
    phone_parser.add_argument('-o', '--output', help='Save output (supports .txt or .json)')

    # Local AI commands. These communicate only with the configured Ollama endpoint.
    ai_chat_parser = subparsers.add_parser('ai-chat', help='Chat with the local Ollama model')
    ai_chat_parser.add_argument('--model', help='Ollama model name (overrides GHOSTSEC_OLLAMA_MODEL)')

    ai_analyze_parser = subparsers.add_parser('ai-analyze', help='Analyze an existing local JSON/text/log report')
    ai_analyze_parser.add_argument('file', help='Path to an existing report file')
    ai_analyze_parser.add_argument('--model', help='Ollama model name (overrides GHOSTSEC_OLLAMA_MODEL)')

    ai_assess_parser = subparsers.add_parser("ai-assess", help="Plan and execute approved defensive scans")
    ai_assess_parser.add_argument("request", help="Describe the defensive assessment")
    ai_assess_parser.add_argument("--authorize", dest="authorized_targets", action="append", required=True, help="Explicitly authorize a hostname or IP; repeat for multiple targets")
    ai_assess_parser.add_argument("--model", help="Ollama model name")

    history_parser = subparsers.add_parser("history", help="List saved AI assessments")
    history_parser.add_argument("--limit", type=int, default=20, help="Number of sessions to show (1-500)")

    report_parser = subparsers.add_parser("report", help="Display a saved assessment report")
    report_parser.add_argument("session_id", type=int, help="Assessment session ID")

    export_parser = subparsers.add_parser("export", help="Export a saved assessment report")
    export_parser.add_argument("session_id", type=int, help="Assessment session ID")
    export_parser.add_argument("--format", choices=("html", "pdf", "both"), default="html", help="Output format (default: html)")
    export_parser.add_argument("--output-dir", default="reports", help="Directory for exported reports (default: ./reports)")

    strix_parser = subparsers.add_parser("strix", help="Run external Strix AI pentesting assessment")
    strix_parser.add_argument("target", help="Authorized target URL, domain, IP, or local path")
    strix_parser.add_argument("--scan-mode", choices=("quick", "standard", "deep"), help="Optional Strix scan mode")
    strix_parser.add_argument("--instruction", help="Optional testing instruction for Strix")
    strix_parser.add_argument("--timeout", type=int, default=1800, help="Timeout in seconds (1-3600, default: 1800)")
    strix_parser.add_argument("-y", "--yes", action="store_true", help="Confirm authorization to assess the target")
    strix_parser.add_argument("-o", "--output", help="Save output to a file")

    args = parser.parse_args()

    # Drop into interactive menu if no arguments are passed or -i is used
    if len(sys.argv) == 1 or args.interactive:
        interactive_menu()
        return

    # Assessment history and saved reports.
    if args.command == "history":
        print_banner()
        try:
            show_assessment_history(args.limit)
        except (OSError, ValueError) as exc:
            parser.exit(1, "[!] GhostSec history: " + str(exc) + "\n")
        return

    if args.command == "report":
        print_banner()
        try:
            show_saved_assessment_report(args.session_id)
        except (OSError, ValueError) as exc:
            parser.exit(1, "[!] GhostSec report: " + str(exc) + "\n")
        return

    if args.command == "export":
        print_banner()
        try:
            outputs = export_session(
                args.session_id,
                output_dir=args.output_dir,
                format=args.format,
            )
            for kind, output_path in outputs.items():
                print("[+] {} report saved: {}".format(kind.upper(), output_path))
        except (OSError, ValueError, RuntimeError) as exc:
            parser.exit(1, "[!] GhostSec export: {}\n".format(exc))
        return

    # Direct Command Line Usage
    if args.command == "ai-assess":
        print_banner()
        try:
            run_ai_assessment(args.request, args.authorized_targets, model=args.model)
        except (OllamaError, OrchestrationError, OSError, ValueError) as exc:
            parser.exit(1, f"[!] GhostSec AI: {exc}\n")
        return

    if args.command == 'ai-chat':
        print_banner()
        try:
            ai_run_chat(model=args.model)
        except OllamaError as exc:
            parser.exit(1, f"[!] GhostSec AI: {exc}\n")
        return
    elif args.command == 'ai-analyze':
        print_banner()
        try:
            print(ai_analyze_file(args.file, model=args.model))
        except (OllamaError, OSError, ValueError) as exc:
            parser.exit(1, f"[!] GhostSec AI: {exc}\n")
        return

    print_banner()
    if args.command == 'scan':
        try:
            port_scanner(args.target, args.start, args.end, args.output)
        except ValueError as exc:
            parser.exit(2, "[!] Invalid scan: " + str(exc) + "\n")
    elif args.command == 'subdomain':
        subdomain_finder(args.domain, args.wordlist, args.output)
    elif args.command == 'passwd':
        password_strength(args.password)
    elif args.command == 'sysinfo':
        system_info(args.output)
    elif args.command == 'log':
        log_analyzer(args.file, args.output)
    elif args.command == 'url':
        result = analyze_url(args.url, check_urlhaus=not args.no_urlhaus)
        print_url_report(result)
        if args.output:
            save_results('URL Risk Detector', result, args.output)
    elif args.command == 'breach':
        result = breach_lookup(args.account)
        print_breach_report(result)
        if args.output:
            save_results('Breach Exposure OSINT', result, args.output)
    elif args.command == 'phone':
        try:
            result = phone_osint_lookup(args.number, default_region=args.region)
            print_phone_osint_report(result)
            if args.output:
                save_results('Phone Number OSINT', result, args.output)
        except (ValueError, RuntimeError) as exc:
            print(f"{Fore.RED}[!] {exc}{Style.RESET_ALL}")
    elif args.command == "strix":
        if not args.yes:
            confirm = input(
                f"Confirm you are authorized to assess '{args.target}' with Strix? [y/N]: "
            ).strip().lower()
            if confirm not in ("y", "yes"):
                parser.exit(1, "[!] Strix assessment cancelled.\n")
        try:
            run_strix_assessment(
                args.target,
                scan_mode=args.scan_mode,
                instruction=args.instruction,
                output_file=args.output,
                timeout=args.timeout,
            )
        except (ValueError, ScannerExecutionError) as exc:
            parser.exit(1, f"[!] GhostSec Strix: {exc}\n")

if __name__ == "__main__":
    main()
