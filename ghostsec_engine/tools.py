#!/usr/bin/env python3
"""GhostSec scanner runners with explicit execution-failure reporting."""

import subprocess


class ScannerExecutionError(RuntimeError):
    """Raised when an approved scanner cannot complete successfully."""


def _validate_command(
    command: list[str],
    allowed: set[str],
    timeout: int,
    max_timeout: int = 300,
) -> None:
    if not isinstance(command, list) or not command:
        raise ValueError("A non-empty command argument list is required.")
    if any(not isinstance(arg, str) or not arg or chr(0) in arg for arg in command):
        raise ValueError("Command arguments must be non-empty strings without NUL bytes.")
    if command[0] not in allowed:
        raise ValueError("Executable is not in the scanner allowlist.")
    if len(command) > 32 or any(len(arg) > 4096 for arg in command):
        raise ValueError("Scanner command exceeds argument limits.")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= max_timeout:
        raise ValueError(f"Scanner timeout must be between 1 and {max_timeout} seconds.")


def _execute_command(
    command: list[str],
    timeout: int,
    *,
    capture_output: bool = True,
    ok_return_codes: tuple[int, ...] = (0,),
) -> str:
    try:
        result = subprocess.run(
            command,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(
            "Scanner timed out after {} seconds.".format(timeout)
        ) from exc
    except FileNotFoundError as exc:
        raise ScannerExecutionError(
            "Scanner executable is not installed or not on PATH: {}".format(command[0])
        ) from exc
    except OSError as exc:
        raise ScannerExecutionError("Scanner execution failed: {}".format(exc)) from exc

    output = (result.stdout or "").strip() if capture_output else ""
    errors = (result.stderr or "").strip() if capture_output else ""
    return_code = getattr(result, "returncode", 0)

    if return_code not in ok_return_codes:
        details = "\n".join(part for part in (output, errors) if part)
        message = "{} exited with status {}.".format(command[0], return_code)
        if details:
            message += "\n" + details
        raise ScannerExecutionError(message)

    if not capture_output:
        return ""
    if output and errors:
        return output + "\n[STDERR]\n" + errors
    if output:
        return output
    if errors:
        return errors
    return "[!] Tool returned no output."


def run_tool(command: list[str], timeout: int = 120) -> str:
    """Run an allowlisted scanner without invoking a shell."""
    allowed = {"nmap", "whois", "whatweb", "curl", "dig", "nikto", "strix"}
    _validate_command(command, allowed, timeout, max_timeout=300)
    return _execute_command(command, timeout, capture_output=True, ok_return_codes=(0,))


def run_nmap(target: str) -> str:
    """Run Nmap service/version detection and default scripts on an authorized target."""
    print(f"  [*] nmap -sV -sC -T4 --open {target}")
    return run_tool(["nmap", "-sV", "-sC", "-T4", "--open", target], timeout=180)


def run_whois(target: str) -> str:
    """Retrieve domain or IP registration information."""
    print(f"  [*] whois {target}")
    return run_tool(["whois", target], timeout=30)


def run_whatweb(target: str) -> str:
    """Fingerprint web technologies on an authorized host."""
    print(f"  [*] whatweb -a 3 {target}")
    return run_tool(["whatweb", "-a", "3", target], timeout=60)


def run_curl_headers(target: str) -> str:
    """Retrieve HTTP headers for an authorized host."""
    print(f"  [*] curl -sI http://{target}")
    output = run_tool([
        "curl", "-sI", "--max-time", "10", "--location", f"http://{target}"
    ], timeout=20)
    https_output = run_tool([
        "curl", "-sI", "--max-time", "10", "--location", "-k", f"https://{target}"
    ], timeout=20)
    return f"[HTTP Headers]\n{output}\n\n[HTTPS Headers]\n{https_output}"


def run_dig(target: str) -> str:
    """Retrieve A, MX, NS and TXT DNS records."""
    print(f"  [*] dig {target} ANY")
    a_record = run_tool(["dig", "+short", "A", target], timeout=15)
    mx_record = run_tool(["dig", "+short", "MX", target], timeout=15)
    ns_record = run_tool(["dig", "+short", "NS", target], timeout=15)
    txt_record = run_tool(["dig", "+short", "TXT", target], timeout=15)
    return (
        f"[A Records]\n{a_record}\n\n"
        f"[MX Records]\n{mx_record}\n\n"
        f"[NS Records]\n{ns_record}\n\n"
        f"[TXT Records]\n{txt_record}"
    )


def run_nikto(target: str) -> str:
    """Run Nikto after explicit approval; this is an active, noisy check."""
    print(f"  [*] nikto -h {target}  (this may take a while...)")
    return run_tool(["nikto", "-h", target, "-nointeractive"], timeout=300)


def run_strix(
    target: str,
    scan_mode: str | None = None,
    instruction: str | None = None,
    timeout: int = 1800,
    stream: bool = False,
) -> str:
    """Run the external Strix CLI in non-interactive mode on an authorized target."""
    if not isinstance(target, str) or not target.strip() or chr(0) in target:
        raise ValueError("A non-empty Strix target is required.")
    clean_target = target.strip()
    if clean_target.startswith("-"):
        raise ValueError("Strix target cannot start with '-'.")

    command = ["strix", "-n", "--target", clean_target]

    if scan_mode is not None:
        if (
            not isinstance(scan_mode, str)
            or not scan_mode.strip()
            or scan_mode.strip().startswith("-")
            or not all(ch.isalnum() or ch in "-_" for ch in scan_mode.strip())
        ):
            raise ValueError("Strix scan_mode must be a valid mode name.")
        command.extend(["--scan-mode", scan_mode.strip()])

    if instruction is not None:
        if (
            not isinstance(instruction, str)
            or not instruction.strip()
            or chr(0) in instruction
            or len(instruction.strip()) > 2000
        ):
            raise ValueError("Strix instruction must be 1 to 2000 characters.")
        command.extend(["--instruction", instruction.strip()])

    _validate_command(command, {"strix"}, timeout, max_timeout=3600)
    print(f"  [*] {' '.join(command[:4])} ... (timeout: {timeout}s)")
    # Strix exits with status 2 when security findings are discovered.
    return _execute_command(
        command,
        timeout,
        capture_output=not stream,
        ok_return_codes=(0, 2),
    )
