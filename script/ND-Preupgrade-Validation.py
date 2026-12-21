#!/usr/bin/env python3
"""
Nexus Dashboard Pre-upgrade Validation Script

This script performs health checks on a Nexus Dashboard cluster:
- Each node processes its own tech support files locally
- All validation checks run in parallel across the cluster
- Results are aggregated at the end for a comprehensive report

Author: joelebla@cisco.com
Version: 1.0.43 (December 21, 2026)
"""

import re
import shutil
import subprocess
import threading
import platform
import socket
import time
import sys
import os
import json
import math
import shlex
import getpass
import glob
import signal
import tempfile
import platform
import traceback
import argparse
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# The optional NDO add-on is never inspected in default mode.
NDO_ADDON_INTERFACE = 1
NDO_SCRIPT_VERSION = "1.0.43-ndo-addon.1"
_NDO_ADDON = None


def _load_ndo_addon():
    """Load only our sibling add-on, registering before dataclass execution."""
    global _NDO_ADDON
    if _NDO_ADDON is None:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ndo_preupgrade.py")
        if not os.path.isfile(path):
            raise RuntimeError(
                "Missing ndo_preupgrade.py: it must be in the same folder as "
                "ND-Preupgrade-Validation.py. ND-only validation does not need it.")
        spec = importlib.util.spec_from_file_location("ndo_preupgrade", path)
        addon = importlib.util.module_from_spec(spec)
        previous = sys.modules.get(spec.name)
        sys.modules[spec.name] = addon
        old_bytecode = sys.dont_write_bytecode
        try:
            sys.dont_write_bytecode = True
            spec.loader.exec_module(addon)
            if (getattr(addon, "NDO_ADDON_INTERFACE", None) != NDO_ADDON_INTERFACE or
                    getattr(addon, "NDO_SCRIPT_VERSION", None) != NDO_SCRIPT_VERSION):
                raise RuntimeError(
                    "ndo_preupgrade.py is from a different release than "
                    "ND-Preupgrade-Validation.py; download both from the same release")
            addon.bind_controller(sys.modules[__name__])
        except BaseException:
            if previous is None:
                sys.modules.pop(spec.name, None)
            else:
                sys.modules[spec.name] = previous
            raise
        finally:
            sys.dont_write_bytecode = old_bytecode
        _NDO_ADDON = addon
    return _NDO_ADDON


# Inert unless the exact --ndo token is supplied.
_NDO_CONTEXT = None

def _run_bounded(cmd, timeout=120):
    """Run a short SSH/SCP command in an isolated group; reap on timeout.

    Return a CompletedProcess with byte output and code 124 on timeout. Discard
    partial stderr on timeout so connection-refused retry logic cannot replay
    an operation whose remote outcome is unknown.
    """
    process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, _ = process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            stdout = b""
        finally:
            # Also kill descendants if the group leader exited during grace.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        stdout, _ = process.communicate()
        stderr = "Command timed out after {}s".format(timeout).encode('utf-8')
        return subprocess.CompletedProcess(cmd, 124, stdout, stderr)


# Set up logging
def setup_logging():
    """Set up logging configuration"""
    log_dir = os.path.expanduser("~/nd_validation_logs")
    try:
        os.makedirs(log_dir)
    except OSError:
        pass  # Directory already exists
    
    log_file = "{}/nd_validation_{}.log".format(log_dir, datetime.now().strftime('%Y%m%d'))
    
    # Create debug log directly in final-results directory (bundled into .tgz for TAC SR)
    results_dir = os.path.join(os.getcwd(), "final-results")
    try:
        os.makedirs(results_dir)
    except OSError:
        pass  # Directory already exists
    debug_log = os.path.join(results_dir, "nd_validation_debug.log")
    
    # Configure logging
    logging.basicConfig(
        level=logging.DEBUG,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file)
        ]
    )
    
    logger = logging.getLogger(__name__)
    
    # Add console handler with higher log level
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.INFO)  # Only INFO and above show on console
    console_formatter = logging.Formatter('%(levelname)s: %(message)s')
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    # Configure file handler for debug logging
    debug_handler = logging.FileHandler(debug_log)
    debug_handler.setLevel(logging.DEBUG)
    debug_formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    debug_handler.setFormatter(debug_formatter)
    logger.addHandler(debug_handler)
    
    # Downgrade INFO messages to DEBUG for console
    for handler in logging.getLogger().handlers:
        if isinstance(handler, logging.StreamHandler) and handler.level == logging.INFO:
            handler.setLevel(logging.ERROR)  # Only show errors on console
    
    console_handler.setLevel(logging.ERROR)
    
    return logger

# Initialize logger as None - will be set up in main()
logger = None  

# Directly launched local workers stay tracked so they can be reaped and do not
# accumulate as zombie child processes during a long validation run.
_LOCAL_WORKER_PROCESSES = {}
_LOCAL_WORKER_PROCESSES_LOCK = threading.Lock()

# Set up formatting constants
PASS = "\033[1;32mPASS\033[0m"
FAIL = "\033[1;31mFAIL\033[0m"
WARNING = "\033[1;33mWARNING\033[0m"


def parse_system_config_top_level(output):
    """Parse scalar top-level fields from ``acs system-config`` output.

    The command emits YAML, but the validation script intentionally has no
    PyYAML dependency. Consumers currently need only top-level scalar fields
    such as ``deploymentMode``, ``nodeName``, ``model``, and ``nodeRole``.
    Indented/nested content is ignored so a nested key can never overwrite a
    cluster- or node-level value with the same name.
    """
    fields = {}
    if not isinstance(output, str):
        return fields

    for raw_line in output.splitlines():
        if not raw_line or raw_line[0].isspace() or raw_line.startswith("-"):
            continue

        key, separator, value = raw_line.partition(":")
        key = key.strip()
        if not separator or not re.match(r"^[A-Za-z][A-Za-z0-9_]*$", key):
            continue

        value = value.strip()
        if not value:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        fields[key] = value

    return fields

def check_environment():
    """
    Check if the environment has all required dependencies installed.
    Returns a tuple of (ready, missing_dependencies, installation_instructions)
    """
    # List of required external programs
    required_programs = {
        "sshpass": "sshpass is required for password-based SSH authentication"
    }
    
    # List of required Python modules
    required_modules = [
        "concurrent", # For ThreadPoolExecutor
        "json",       # For JSON handling
        "re",         # For regex
        "logging",    # For logging
        "datetime",   # For date/time operations
        "argparse",   # For command line arguments
        "getpass",    # For password input
        "tempfile",   # For temporary file handling
        "shlex",      # For shell command escaping
        "signal",     # For signal handling
        "subprocess", # For running external commands
        "threading",  # For threading support
        "math",       # For math functions
        "traceback"   # For exception traceback
    ]
    
    # Check if we're running on APIC
    is_apic = False
    try:
        # More reliable APIC detection methods
        if os.path.exists("/aci"):  # APIC has /aci directory
            is_apic = True
        elif "admin@" in os.environ.get("PS1", "") and os.path.exists("/mit"):  # PS1 environment variable and /mit directory
            is_apic = True
        elif subprocess.call("which acidiag >/dev/null 2>&1", shell=True) == 0:  # Check for acidiag command
            is_apic = True
            
        if is_apic:
            logger.info("Detected APIC environment")
    except:
        pass
    
    # Check if we're running in Windows
    is_windows = platform.system() == "Windows"
    
    missing = []
    
    # Check external programs (skip sshpass check on Windows or APIC)
    if not is_windows and not is_apic:
        for program, description in required_programs.items():
            # Check if the program is in PATH
            try:
                subprocess.run(["which", program], 
                              stdout=subprocess.PIPE, 
                              stderr=subprocess.PIPE, 
                              check=True)
            except (subprocess.SubprocessError, FileNotFoundError):
                missing.append(f"External program: {program} - {description}")
    
    # Check Python modules
    for module in required_modules:
        try:
            __import__(module)
        except ImportError:
            missing.append(f"Python module: {module}")
    
    # Generate installation instructions
    instructions = []
    
    if missing and not is_apic:  # Skip instructions for APIC
        if is_windows:
            instructions.append("Windows detected. For best compatibility, consider running this script in WSL (Windows Subsystem for Linux).")
            instructions.append("\nFor external programs:")
            instructions.append("Install Git Bash or WSL and run 'apt-get install sshpass'")
        else:
            # Linux/MacOS instructions
            instructions.append("To install missing dependencies:")
            
            # Instructions for external programs
            program_missing = [dep for dep in missing if dep.startswith("External program")]
            if program_missing:
                instructions.append("\nFor external programs:")
                instructions.append("sudo apt-get update")
                instructions.append("sudo apt-get install sshpass")
            
            # Instructions for Python modules
            module_missing = [dep for dep in missing if dep.startswith("Python module")]
            if module_missing:
                instructions.append("\nFor Python modules:")
                instructions.append("No additional Python modules required")
        
        instructions.append("\nAfter installing dependencies, run this script again.")
        instructions.append("Or use --ignore-deps flag to run anyway.")
    
    # Success if no missing dependencies OR we're on APIC (auto-pass)
    return ((len(missing) == 0) or is_apic, missing, instructions)

class SSHCommand:
    """Context manager for handling SSH commands with proper cleanup"""

    def __init__(self, node_manager, node, command, mask_password=True):
        self.node_manager = node_manager
        self.node = node
        self.command = command
        self.mask_password = mask_password
        self.process = None
        self.stdout = None
        self.stderr = None
        self.returncode = None

    def __enter__(self):
        """Start the SSH command when entering context"""
        try:
            # Use centralized SSH command builder with connection multiplexing
            full_cmd = self.node_manager.build_ssh_command(self.node['ip'], self.command)

            # Create masked version for logs
            if self.mask_password:
                masked_cmd = full_cmd.replace(self.node_manager.password, "********")
                logger.debug(f"Executing SSH command (masked): {masked_cmd}")

            # Execute the command
            self.process = subprocess.Popen(
                full_cmd, 
                shell=True, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE
            )

            return self
        except Exception as e:
            logger.error(f"Error starting SSH command: {str(e)}")
            raise

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Clean up resources when exiting context"""
        if self.process:
            try:
                # If process is still running, terminate it
                if self.returncode is None:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
            except:
                pass

        return False  # Don't suppress exceptions

    def get_results(self, timeout=None):
        """Get command results within the context"""
        if not self.process:
            return "", "", 1

        try:
            self.stdout, self.stderr = self.process.communicate(timeout=timeout)
            self.returncode = self.process.returncode

            stdout_str = self.stdout.decode('utf-8').strip()
            stderr_str = self.stderr.decode('utf-8').strip()

            # If we got a failure with no error message, try to get the actual SSH error
            if self.returncode != 0 and not stderr_str and not stdout_str:
                logger.debug(f"Empty error output from sshpass, attempting direct SSH diagnostic")
                try:
                    # Build SSH options string
                    ssh_opts = " ".join(self.node_manager.ssh_options)
                    if self.node_manager.legacy_ssh_mode:
                        ssh_opts += " -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedKeyTypes=+ssh-rsa"

                    # Try SSH without sshpass to see the actual error
                    # SSH handles bare IPv6 natively; no brackets needed here
                    diagnostic_cmd = f"ssh {ssh_opts} -o BatchMode=yes {self.node_manager.username}@{self.node['ip']} 'echo test' 2>&1"
                    logger.debug(f"Running diagnostic: {diagnostic_cmd}")

                    diag_process = subprocess.Popen(diagnostic_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    diag_out, _ = diag_process.communicate(timeout=5)
                    diag_output = diag_out.decode('utf-8').strip()

                    if diag_output:
                        logger.debug(f"Diagnostic output: {diag_output}")
                        stderr_str = diag_output
                except Exception as diag_e:
                    logger.debug(f"Diagnostic command failed: {str(diag_e)}")

            return (stdout_str, stderr_str, self.returncode)

        except subprocess.TimeoutExpired:
            self.process.kill()
            self.stdout, self.stderr = self.process.communicate()
            self.returncode = self.process.returncode

            return (
                "Command timed out",
                self.stderr.decode('utf-8').strip(),
                self.returncode
            )

def is_valid_ip(ip):
    """Validate if the string is a valid IPv4 or IPv6 address"""
    try:
        import ipaddress
        # Try to parse as IPv4 or IPv6
        ipaddress.ip_address(ip)
        return True
    except (ValueError, AttributeError):
        return False

def bracket_ipv6(ip):
    """Wrap an IPv6 address in brackets for use in URLs and SCP commands.
    Returns the address unchanged if it is IPv4 or a hostname."""
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        if addr.version == 6:
            return f"[{ip}]"
    except (ValueError, AttributeError):
        pass
    return ip

def is_valid_fqdn(hostname):
    """Validate if the string is a valid hostname or FQDN"""
    if not hostname or len(hostname) > 253:
        return False
    # Strip optional trailing dot (fully-qualified)
    hostname = hostname.rstrip('.')
    labels = hostname.split('.')
    label_pattern = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$')
    return all(label_pattern.match(label) for label in labels)

def is_valid_host(host):
    """Validate if the string is a valid IPv4/IPv6 address or hostname/FQDN"""
    return is_valid_ip(host) or is_valid_fqdn(host)

def _count_ssh_connections():
    """Count established TCP connections with SSH on either endpoint."""
    def count_proc_table(stream):
        count = 0
        for line in stream:
            fields = line.split()
            if len(fields) >= 4 and fields[3] == "01":
                if any(endpoint.endswith(":0016") for endpoint in fields[1:3]):
                    count += 1
        return count

    try:
        with open("/proc/net/tcp") as stream:
            count = count_proc_table(stream)
    except FileNotFoundError:
        netstat = shutil.which("netstat")
        if not netstat:
            return 5
        output = subprocess.check_output(
            [netstat, "-an", "-p", "tcp"], stderr=subprocess.DEVNULL,
            universal_newlines=True, timeout=5,
        )
        count = 0
        for line in output.splitlines():
            fields = line.split()
            if len(fields) >= 6 and fields[0].startswith("tcp") and fields[-1] == "ESTABLISHED":
                if any(re.search(r"[:.]22$", endpoint) for endpoint in fields[3:5]):
                    count += 1
        return count

    try:
        with open("/proc/net/tcp6") as stream:
            return count + count_proc_table(stream)
    except FileNotFoundError:
        return count


def check_system_resources():
    """
    Check system resources to determine optimal parallelism for worker script deployment.
    Returns a dictionary with resource information and recommended node concurrency.
    """
    resources = {}
    
    # Check for CPU count via /proc/cpuinfo
    try:
        cpu_count = 0
        with open('/proc/cpuinfo', 'r') as f:
            for line in f:
                if line.startswith('processor'):
                    cpu_count += 1
        resources["cpu_count"] = cpu_count
        logger.debug(f"Detected {cpu_count} CPU cores")
    except Exception as e:
        resources["cpu_count"] = 2  # Conservative default
        logger.debug(f"Couldn't read CPU info: {str(e)}. Assuming 2 cores.")
    
    # Check memory via /proc/meminfo
    try:
        with open('/proc/meminfo', 'r') as f:
            for line in f:
                if line.startswith('MemTotal:'):
                    # Memory is in kB in /proc/meminfo
                    mem_kb = int(line.split()[1])
                    mem_gb = round(mem_kb / (1024 * 1024), 2)
                    resources["memory_gb"] = mem_gb
                    logger.debug(f"Detected {mem_gb} GB memory")
                    break
    except Exception as e:
        resources["memory_gb"] = 4  # Conservative default
        logger.debug(f"Couldn't read memory info: {str(e)}. Assuming 4GB.")
    
    # Check load average
    try:
        with open('/proc/loadavg', 'r') as f:
            load = f.read().strip().split()
            resources["load_1min"] = float(load[0])
            resources["load_5min"] = float(load[1])
            resources["load_15min"] = float(load[2])
            logger.debug(f"Current load averages: {load[0]} (1min), {load[1]} (5min), {load[2]} (15min)")
    except Exception as e:
        resources["load_1min"] = 1.0  # Default value
        logger.debug(f"Couldn't read load average: {str(e)}")
    
    # Check current SSH connections
    try:
        conn_count = _count_ssh_connections()
        resources["current_connections"] = conn_count
        logger.debug(f"Currently active SSH connections: {conn_count}")
    except Exception as e:
        resources["current_connections"] = 5  # Assume moderate usage
        logger.debug(f"Couldn't check SSH connections: {str(e)}")
    
    # Calculate recommended concurrent node processing based on resources
    if resources.get("cpu_count", 0) > 0:
        # Base node count on CPU cores - allow for some overhead
        node_base = max(2, resources["cpu_count"] - 1)
        
        # Adjust for memory (approximately 300MB per node)
        if "memory_gb" in resources:
            memory_capacity = int(resources["memory_gb"] * 3)  # ~300MB per node
            node_base = min(node_base, memory_capacity)
            
        # Adjust for current load
        if "load_5min" in resources:
            load_factor = resources["load_5min"] / resources["cpu_count"]
            if load_factor > 0.7:  # High load
                node_base = max(2, node_base - 2)
            elif load_factor < 0.3:  # Low load
                node_base = min(node_base + 1, resources["cpu_count"])
                
        # Adjust for existing SSH connections
        if "current_connections" in resources:
            conn_adjust = resources["current_connections"] // 3  # Every 3 connections reduces by 1
            node_base = max(2, node_base - conn_adjust)
            
        # Cap at reasonable maximum and minimum
        recommended = min(node_base, 7)  # Never process more than 7 nodes simultaneously
        recommended = max(recommended, 1)  # Always process at least 1 node
    else:
        recommended = 2  # Default fallback
        
    resources["recommended_parallelism"] = recommended
    logger.info(f"Recommended concurrent nodes: {recommended}")
    
    return resources

# Upstream bug fix: ignore the platform-managed rescue container rootfs.
_RESCUE_USER_ROOT_FILESYSTEM_PREFIX = "/dev/mapper/"
_RESCUE_USER_ROOT_FILESYSTEM_SUFFIX = "-lxcsh--rescue--user"
_RESCUE_USER_ROOT_MOUNT_POINTS = frozenset((
    "/",
    "/config/lxcsh/lxc/lxcsh-rescue-user/rootfs",
))


# Deliberate fix 6: ND 4.3 caps /logs/k8/kubelet by rotation (100 compressed files
# plus the live log) at ~72-82% of its 1.9 GB volume, so the generic 80% gate flaps.
# 4.2.1 plateaus at ~77% and keeps the base threshold; ND's own anomaly uses 90%.
_KUBELET_LOG_MOUNT = "/logs/k8/kubelet"


def _disk_usage_threshold(mount_point, nd_version):
    """Return the failure threshold (percent) for one mount on this ND release."""
    if mount_point == _KUBELET_LOG_MOUNT:
        match = re.match(r"^\s*(\d+)\.(\d+)", str(nd_version or ""))
        if match and (int(match.group(1)), int(match.group(2))) >= (4, 3):
            return 90
    return 80


def _is_platform_managed_rescue_root(filesystem, mount_point):
    """Identify the appliance-managed rescue shell, not an ND data volume."""
    return (
        filesystem.startswith(_RESCUE_USER_ROOT_FILESYSTEM_PREFIX)
        and filesystem.endswith(_RESCUE_USER_ROOT_FILESYSTEM_SUFFIX)
        and mount_point in _RESCUE_USER_ROOT_MOUNT_POINTS
    )


class NDNodeManager:
    """Manages Nexus Dashboard nodes and their information"""

    def __init__(self, nd_ip, username="rescue-user", password=None):
        """Initialize with the Nexus Dashboard IP"""
        self.nd_ip = nd_ip
        self.username = username
        self.password = password
        # sshpass -e reads SSHPASS from the inherited environment, so the
        # password never appears in a command line (visible to all users via ps).
        os.environ["SSHPASS"] = password or ""
        self.nodes = []
        # Preserve discovery results separately from ``self.nodes``. Later
        # validation stages narrow ``self.nodes`` when a node is ineligible,
        # but cluster-wide feature applicability must still consider every
        # active node that was originally discovered.
        self.discovered_nodes = []
        self.connection = None
        self.version = None  # Store ND version for version-specific commands
        self.legacy_ssh_mode = False  # Track if we need ssh-rsa compatibility
        # Collect the entry node's ``acs system-config`` once during startup.
        # Other nodes are collected lazily only for node-specific consumers.
        self.system_config = {}
        self.system_config_raw = ""
        self.system_config_error = None
        self._system_config_cache = {}
        self._system_config_cache_lock = threading.Lock()

        # SSH Connection Multiplexing Options for 30-50% performance improvement
        # Start without ssh-rsa for security, add it only if needed
        self.ssh_options = [
            "-o StrictHostKeyChecking=no",
            "-o UserKnownHostsFile=/dev/null", 
            "-o LogLevel=ERROR",
            "-o ConnectTimeout=30",
            "-o ControlMaster=auto",
            "-o ControlPath=/tmp/ssh-nd-%C",
            "-o ControlPersist=300"  # Keep connections alive for 5 minutes
        ]

    def build_ssh_command(self, node_ip, command, timeout=30):
        """Centralized SSH command builder with connection multiplexing"""
        ssh_opts = self.ssh_options.copy()

        # Add legacy SSH options if we've detected the need for them
        if self.legacy_ssh_mode:
            ssh_opts.extend([
                "-o HostKeyAlgorithms=+ssh-rsa",
                "-o PubkeyAcceptedKeyTypes=+ssh-rsa"
            ])

        # SSH handles bare IPv6 addresses natively (user@2001:db8::1);
        # brackets are only needed for SCP and URLs.
        ssh_opts_str = " ".join(ssh_opts)
        # sshpass -e reads the password from the SSHPASS environment variable set
        # in __init__; it must not be placed on the command line.
        return f"sshpass -e ssh {ssh_opts_str} {self.username}@{node_ip} \"{command}\""

    def build_scp_command(self, local_file, node_ip, remote_file):
        """Centralized SCP command builder with connection multiplexing"""
        ssh_opts = self.ssh_options.copy()

        # Add legacy SSH options if we've detected the need for them
        if self.legacy_ssh_mode:
            ssh_opts.extend([
                "-o HostKeyAlgorithms=+ssh-rsa",
                "-o PubkeyAcceptedKeyTypes=+ssh-rsa"
            ])

        # SCP requires IPv6 addresses wrapped in brackets because ':' separates host from path
        ssh_opts_str = " ".join(ssh_opts)
        scp_ip = bracket_ipv6(node_ip)
        remote_spec = f"{self.username}@{scp_ip}:{remote_file}"
        # Use SSHPASS environment variable method which is more reliable than -p flag
        return (
            f"sshpass -e scp {ssh_opts_str} "
            f"{shlex.quote(str(local_file))} {shlex.quote(remote_spec)}"
        )

    def build_scp_download_command(self, node_ip, remote_file, local_file):
        """Build SCP command to download a file FROM a node TO localhost"""
        ssh_opts = self.ssh_options.copy()

        if self.legacy_ssh_mode:
            ssh_opts.extend([
                "-o HostKeyAlgorithms=+ssh-rsa",
                "-o PubkeyAcceptedKeyTypes=+ssh-rsa"
            ])

        ssh_opts_str = " ".join(ssh_opts)
        scp_ip = bracket_ipv6(node_ip)
        remote_spec = f"{self.username}@{scp_ip}:{remote_file}"
        return (
            f"sshpass -e scp {ssh_opts_str} "
            f"{shlex.quote(remote_spec)} {shlex.quote(str(local_file))}"
        )

    def enable_legacy_ssh_mode(self):
        """Enable legacy SSH mode (ssh-rsa) for compatibility with older ND versions"""
        if not self.legacy_ssh_mode:
            self.legacy_ssh_mode = True
            logger.warning("Enabling legacy SSH mode (ssh-rsa) for compatibility with older Nexus Dashboard host keys")

    def _check_crypto_policy(self):
        """Check if system crypto policy is blocking ssh-rsa"""
        rhel_based = False
        try:
            # Try to get current crypto policy (RHEL/CentOS/Fedora/Rocky/Alma)
            result = subprocess.run(
                ['update-crypto-policies', '--show'],
                capture_output=True,
                text=True,
                timeout=5
            )

            if result.returncode == 0:
                rhel_based = True
                policy = result.stdout.strip()
                logger.info(f"Detected RHEL-based crypto policy: {policy}")

                if policy in ['DEFAULT', 'FUTURE', 'FIPS']:
                    # These policies block SHA-1/ssh-rsa
                    print(f"\n{FAIL} System crypto policy is blocking ssh-rsa connections")
                    print(f"      Current policy: {policy}")
                    print(f"\n      \033[1mRHEL/CentOS/Fedora 9+ blocks SHA-1 (used by ssh-rsa) at the system level.\033[0m")
                    print(f"      Your Nexus Dashboard requires ssh-rsa, but the crypto policy prevents it.")
                    print(f"\n      To fix this, enable the LEGACY crypto policy:")
                    print(f"\n        \033[1;36msudo update-crypto-policies --set LEGACY\033[0m")
                    print(f"\n      This allows ssh-rsa connections. After changing the policy:")
                    print(f"        1. No service restart needed (change is immediate)")
                    print(f"        2. Run this script again")
                    print(f"\n      Alternative (more secure): Create custom policy for SSH only:")
                    print(f"        sudo update-crypto-policies --set DEFAULT:SHA1")
                    print(f"\n      See: https://access.redhat.com/articles/3642912")

                    logger.error(f"Crypto policy {policy} is blocking ssh-rsa. User must enable LEGACY policy.")
                    return True

        except FileNotFoundError:
            logger.debug("update-crypto-policies not found - not a RHEL-based system")
        except Exception as e:
            logger.debug(f"Could not check RHEL crypto policy: {str(e)}")

        # If not RHEL-based or policy check didn't trigger, show generic message
        if not rhel_based:
            logger.warning("Legacy SSH failed - may be crypto policy issue on non-RHEL system")
            print(f"\n{FAIL} SSH connection with legacy algorithms failed")
            print(f"\n      \033[1mPossible cause: System crypto policy blocking SHA-1/ssh-rsa\033[0m")
            print(f"      Modern Linux distributions (OpenSSL 3.0+) block weak cryptographic")
            print(f"      algorithms including SHA-1, which is required for ssh-rsa.")
            print(f"\n      Your system appears to be blocking ssh-rsa connections.")
            print(f"\n      For Ubuntu/Debian systems:")
            print(f"        Edit /etc/ssl/openssl.cnf and enable SHA-1 in the [provider_sect]")
            print(f"        See: https://askubuntu.com/q/1233186")
            print(f"\n      For other distributions:")
            print(f"        Check your distribution's documentation for enabling legacy")
            print(f"        cryptographic algorithms or SHA-1 support.")
            print(f"\n      Verify the issue with:")
            print(f"        ssh -vvv -o HostKeyAlgorithms=+ssh-rsa rescue-user@{self.nd_ip}")
            print(f"        (Look for 'error in libcrypto' or similar crypto errors)")
            return True

        return False

    def connect(self):
        """Connect to the main Nexus Dashboard node with automatic legacy SSH fallback"""
        logger.info(f"Connecting to Nexus Dashboard at {self.nd_ip}")

        try:
            # Create a node dict that SSHCommand expects
            node = {"name": "main_node", "ip": self.nd_ip}

            # First attempt: Try with modern SSH (secure by default)
            with SSHCommand(self, node, "echo Connected", mask_password=True) as ssh:
                output, error, returncode = ssh.get_results(timeout=10)

                if returncode == 0 and "Connected" in output:
                    logger.info(f"Successfully connected to Nexus Dashboard at {self.nd_ip}")
                    return True

                # Check if the error is specifically about host key negotiation
                error_is_ssh_negotiation = (
                    "no matching host key type found" in error.lower() or 
                    "their offer: ssh-rsa" in error.lower() or 
                    "unable to negotiate" in error.lower()
                )

                # If we got a connection failure, try legacy mode
                if returncode != 0 and (error_is_ssh_negotiation or not error.strip()):
                    if error_is_ssh_negotiation:
                        logger.warning(f"Modern SSH failed due to host key mismatch: {error}")
                    else:
                        logger.warning(f"SSH connection failed (likely ssh-rsa compatibility issue)")

                    logger.info("Attempting connection with legacy ssh-rsa support...")
                    print(f"{WARNING} SSH connection failed - attempting legacy compatibility mode")

                    # Enable legacy mode and retry
                    self.enable_legacy_ssh_mode()

                    # Second attempt: Retry with legacy SSH support
                    with SSHCommand(self, node, "echo Connected", mask_password=True) as ssh_retry:
                        output_retry, error_retry, returncode_retry = ssh_retry.get_results(timeout=10)

                        if returncode_retry == 0 and "Connected" in output_retry:
                            logger.info(f"Successfully connected using legacy SSH mode")
                            print(f"{PASS} Successfully connected using legacy SSH mode")
                            return True
                        else:
                            # Legacy SSH also failed - check for crypto policy issue
                            logger.error(f"Failed to connect even with legacy SSH: {error_retry}")

                            # Check if this is a crypto policy issue (RHEL 9+)
                            if "error in libcrypto" in error_retry.lower() or not error_retry.strip():
                                crypto_policy_issue = self._check_crypto_policy()
                                if crypto_policy_issue:
                                    return False

                            print(f"{FAIL} Failed to connect even with legacy SSH support")
                            if error_retry.strip():
                                print(f"      Error: {error_retry}")
                            print(f"      Verify:")
                            print(f"        - ND IP is correct: {self.nd_ip}")
                            print(f"        - rescue-user credentials are correct")
                            print(f"        - SSH port 22 is accessible")
                            print(f"      Manual test: ssh -o HostKeyAlgorithms=+ssh-rsa rescue-user@{self.nd_ip}")
                            return False
                else:
                    # Different error - not a host key issue
                    logger.error(f"Failed to connect to Nexus Dashboard: {error}")
                    print(f"{FAIL} Failed to connect to Nexus Dashboard")
                    if error.strip():
                        print(f"      Error: {error}")
                    return False

        except Exception as e:
            logger.exception(f"Error connecting to Nexus Dashboard: {str(e)}")
            print(f"{FAIL} Exception during connection: {str(e)}")
            return False

    def disconnect(self):
        """Disconnect from the main Nexus Dashboard node"""
        if self.connection:
            self.connection.close()
            self.connection = None

    def get_system_config(self, node=None, refresh=False):
        """Return cached top-level ``acs system-config`` fields for a node.

        With ``node=None`` the command targets the entry address supplied to
        the script and stores that snapshot in ``self.system_config`` for
        cluster-level checks. Cache entries are indexed by both target address
        and returned ``nodeName`` so a later discovered-node lookup can reuse
        an entry collected through a VIP or hostname.

        Returns:
            tuple: (fields, error_message). A collection or parse failure
            returns an empty dict and a non-empty error message; it is non-fatal
            to the rest of the validation pipeline.
        """
        target = self.nd_ip if node is None else node.get("ip", self.nd_ip)
        requested_name = None if node is None else node.get("name")
        cache_keys = [("address", target)]
        if requested_name:
            cache_keys.append(("name", requested_name))

        if not refresh:
            with self._system_config_cache_lock:
                for cache_key in cache_keys:
                    cached = self._system_config_cache.get(cache_key)
                    if cached is not None:
                        if node is None:
                            self.system_config = dict(cached["fields"])
                            self.system_config_raw = cached["raw"]
                            self.system_config_error = cached["error"] or None
                        return dict(cached["fields"]), cached["error"]

        command_label = requested_name or target
        logger.info(f"Collecting Nexus Dashboard system configuration from {command_label}")
        process = None
        output = ""
        try:
            cmd = self.build_ssh_command(target, "acs system-config")
            process = subprocess.Popen(
                cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate(timeout=30)

            if process.returncode != 0:
                stderr_text = stderr.decode("utf-8", "replace").strip()
                error = "Failed to get system config"
                if stderr_text:
                    error += f": {stderr_text}"
                fields = {}
            else:
                output = stdout.decode("utf-8", "replace").strip()
                fields = parse_system_config_top_level(output)
                error = "" if fields else "acs system-config returned no parseable top-level fields"

        except subprocess.TimeoutExpired:
            if process is not None:
                process.kill()
                process.communicate()
            fields = {}
            error = "Command timeout while getting system config"
        except Exception as exc:
            fields = {}
            error = f"Unexpected error while getting system config: {str(exc)}"

        parsed_name = fields.get("nodeName") if fields else None
        if (
            not error
            and requested_name
            and parsed_name
            and requested_name.strip().lower() != parsed_name.strip().lower()
        ):
            error = (
                f"System config identity mismatch: requested {requested_name}, "
                f"received {parsed_name}"
            )
            fields = {}

        entry = {
            "fields": fields,
            "raw": output,
            "error": error,
            "source": target,
            "collected_at": time.time(),
        }
        # Do not cache failures: a non-fatal startup miss must not prevent a
        # later node-specific consumer from retrying the live command.
        if not error:
            with self._system_config_cache_lock:
                self._system_config_cache[("address", target)] = entry
                if requested_name:
                    self._system_config_cache[("name", requested_name)] = entry
                if parsed_name:
                    self._system_config_cache[("name", parsed_name)] = entry

        if node is None or (not error and not self.system_config):
            self.system_config = dict(fields)
            self.system_config_raw = output
            self.system_config_error = error or None

        if error:
            logger.warning(f"Could not collect system configuration from {command_label}: {error}")
        else:
            logger.info(
                "Cached system configuration from "
                f"{parsed_name or command_label} "
                f"(deploymentMode={fields.get('deploymentMode', 'unknown')})"
            )

        return dict(fields), error

    def get_running_deployment_mode(self):
        """Return one confirmed running deployment mode for active nodes.

        ``deploymentMode`` is cluster-scoped, but comparing every active node's
        cached snapshot prevents a stale or transitional node from turning the
        reserved-tenant check into a false not-applicable PASS. Missing,
        conflicting, or unreadable values return ``None`` so callers retain
        their conservative fallback.
        """
        cluster_nodes = self.discovered_nodes or self.nodes
        active_nodes = [
            node for node in cluster_nodes
            if not node.get("status") or node.get("status", "").lower() == "active"
        ]
        if not active_nodes:
            mode = self.system_config.get("deploymentMode")
            return mode.strip().lower() if isinstance(mode, str) and mode.strip() else None

        modes = set()
        for node in active_nodes:
            fields, error = self.get_system_config(node)
            mode = fields.get("deploymentMode") if not error else None
            if not isinstance(mode, str) or not mode.strip():
                logger.warning(
                    "Could not confirm a running deployment mode for all active nodes; "
                    "reserved tenant applicability will use the conservative fallback"
                )
                return None
            modes.add(mode.strip().lower())

        if len(modes) != 1:
            logger.warning(
                "Active nodes reported conflicting deployment modes "
                f"({', '.join(sorted(modes))}); reserved tenant applicability "
                "will use the conservative fallback"
            )
            return None

        return next(iter(modes))

    def get_techsupport_command(self):
        """
        Get the appropriate tech support command based on ND version.
        For version 4.x and later: 'acs techsupport collect'
        For versions prior to 4.x: 'acs techsupport collect -s system'
        """
        if not self.version:
            logger.warning("ND version not available, using legacy command")
            return "acs techsupport collect -s system"

        try:
            # Parse version to get major version number
            version_parts = self.version.split('.')

            if len(version_parts) >= 1:
                major = int(version_parts[0])

                # Simple logic: version 4.x and later use new command
                if major >= 4:
                    logger.info(f"Version {self.version} >= 4.x, using new command format")
                    return "acs techsupport collect"
                else:
                    logger.info(f"Version {self.version} < 4.x, using legacy command format")
                    return "acs techsupport collect -s system"
            else:
                logger.warning(f"Could not parse version {self.version}, using legacy command")
                return "acs techsupport collect -s system"

        except Exception as e:
            logger.warning(f"Error parsing version {self.version}: {str(e)}, using legacy command")
            return "acs techsupport collect -s system"

    def check_tmp_space(self, node, tech_support_path):
        """
        Check if /tmp has sufficient space for tech support extraction.
        Returns: (has_space, current_usage_pct, projected_usage_pct, tech_support_size_gb, error_message)
        
        Args:
            node: Node dictionary with 'name' and 'ip'
            tech_support_path: Path to the tech support .tgz file
        
        Returns:
            tuple: (bool, float, float, float, str) - (has_space, current_usage, projected_usage, ts_size_gb, error_msg)
        """
        import subprocess

        try:
            # Step 1: Get current /tmp filesystem usage
            logger.info(f"Checking /tmp space on {node['name']}")
            df_cmd = self.build_ssh_command(node['ip'], "df -h /tmp | tail -1")
            process = subprocess.Popen(df_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=30)

            if process.returncode != 0:
                error_msg = f"Failed to check /tmp space: {stderr.decode('utf-8')}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, 0, 0, 0, error_msg

            # Parse df output
            # Example: /dev/mapper/vg--app-lv--app  500G  350G  125G  74% /tmp
            df_output = stdout.decode('utf-8').strip()
            logger.debug(f"{node['name']} df output: {df_output}")

            parts = df_output.split()
            if len(parts) < 5:
                error_msg = f"Unexpected df output format: {df_output}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, 0, 0, 0, error_msg

            # Extract current usage percentage (column 4, includes % sign)
            current_usage_str = parts[4].rstrip('%')
            try:
                current_usage_pct = float(current_usage_str)
            except ValueError:
                error_msg = f"Failed to parse usage percentage: {parts[4]}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, 0, 0, 0, error_msg

            logger.info(f"{node['name']}: Current /tmp usage: {current_usage_pct}%")

            # Step 2: Get tech support file size
            size_cmd = self.build_ssh_command(node['ip'], f"stat -c %s {tech_support_path} 2>/dev/null || stat -f %z {tech_support_path}")
            process = subprocess.Popen(size_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=30)

            if process.returncode != 0:
                error_msg = f"Failed to get tech support file size: {stderr.decode('utf-8')}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, current_usage_pct, current_usage_pct, 0, error_msg

            try:
                tech_support_size_bytes = int(stdout.decode('utf-8').strip())
                tech_support_size_gb = tech_support_size_bytes / (1024**3)
                logger.info(f"{node['name']}: Tech support size: {tech_support_size_gb:.2f} GB")
            except ValueError:
                error_msg = f"Failed to parse tech support file size: {stdout.decode('utf-8')}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, current_usage_pct, current_usage_pct, 0, error_msg

            # Step 3: Parse total filesystem size and calculate projected usage
            # Extract total size (column 1) - need to handle units (G, T, M, etc.)
            total_size_str = parts[1]
            total_size_gb = self._parse_size_to_gb(total_size_str)

            if total_size_gb == 0:
                error_msg = f"Failed to parse total filesystem size: {total_size_str}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, current_usage_pct, current_usage_pct, tech_support_size_gb, error_msg

            # Sanity check: Warn about abnormally large tech support files (>10GB is unusual)
            if tech_support_size_gb > 10:
                logger.warning(f"{node['name']}: Tech support file is unusually large ({tech_support_size_gb:.2f} GB). "
                             f"This may indicate an issue with tech support generation (e.g., excessive logs).")

            # Calculate current used space in GB
            current_used_gb = (total_size_gb * current_usage_pct) / 100

            # Estimate extracted size (compressed .tgz typically expands 2-3x, use 3x to be safe)
            # NOTE: Worker script extracts directly from source (e.g., /techsupport/) to /tmp
            #       WITHOUT copying the .tgz file first, so we only account for extraction space.
            #       This is only a pre-filter: a nested logs.tgz can expand >100x, so the
            #       worker enforces its own free-space guard while extracting.
            estimated_extracted_size_gb = tech_support_size_gb * 3

            # Calculate projected usage
            projected_used_gb = current_used_gb + estimated_extracted_size_gb
            projected_usage_pct = (projected_used_gb / total_size_gb) * 100

            logger.info(f"{node['name']}: Total /tmp: {total_size_gb:.2f} GB, "
                       f"Currently used: {current_used_gb:.2f} GB ({current_usage_pct}%), "
                       f"Tech support: {tech_support_size_gb:.2f} GB, "
                       f"Est. extracted: {estimated_extracted_size_gb:.2f} GB, "
                       f"Projected usage: {projected_used_gb:.2f} GB ({projected_usage_pct:.1f}%)")

            # Check against 70% threshold
            if projected_usage_pct > 70:
                error_msg = (f"Insufficient /tmp space: current {current_usage_pct:.1f}%, "
                           f"projected {projected_usage_pct:.1f}% (would exceed 70% threshold)")
                logger.warning(f"{node['name']}: {error_msg}")
                return False, current_usage_pct, projected_usage_pct, tech_support_size_gb, error_msg

            logger.info(f"{node['name']}: Space check PASSED - projected usage {projected_usage_pct:.1f}% is within limits")
            return True, current_usage_pct, projected_usage_pct, tech_support_size_gb, ""

        except subprocess.TimeoutExpired:
            error_msg = "Command timeout while checking /tmp space"
            logger.error(f"{node['name']}: {error_msg}")
            return False, 0, 0, 0, error_msg
        except Exception as e:
            error_msg = f"Unexpected error checking /tmp space: {str(e)}"
            logger.exception(f"{node['name']}: {error_msg}")
            return False, 0, 0, 0, error_msg

    def _parse_size_to_gb(self, size_str):
        """
        Parse size string with unit (e.g., '500G', '1.5T', '256M') to GB.
        Returns size in GB as float, or 0 if parsing fails.
        """
        try:
            # Extract numeric part and unit
            import re
            match = re.match(r'^([\d.]+)([KMGT]?)$', size_str, re.IGNORECASE)
            if not match:
                logger.warning(f"Failed to parse size string: {size_str}")
                return 0

            value = float(match.group(1))
            unit = match.group(2).upper() if match.group(2) else ''

            # Convert to GB
            if unit == 'K':
                return value / (1024 * 1024)
            elif unit == 'M':
                return value / 1024
            elif unit == 'G':
                return value
            elif unit == 'T':
                return value * 1024
            else:
                # No unit means bytes
                return value / (1024**3)
        except Exception as e:
            logger.error(f"Error parsing size '{size_str}': {str(e)}")
            return 0

    def check_node_disk_space(self, node):
        """
        Check all directory usage on a node and report any over 80%.
        Returns: (is_healthy, over_threshold_dirs, error_message)
        
        Args:
            node: Node dictionary with 'name' and 'ip'
        
        Returns:
            tuple: (bool, list, str) - (is_healthy, list of (dir, usage) tuples, error_msg)
        """
        import subprocess

        try:
            logger.info(f"Checking disk space on {node['name']}")
            df_cmd = self.build_ssh_command(node['ip'], "df -h")
            process = subprocess.Popen(df_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=30)

            if process.returncode != 0:
                error_msg = f"Failed to check disk space: {stderr.decode('utf-8')}"
                logger.error(f"{node['name']}: {error_msg}")
                return False, [], error_msg

            # Parse df output
            df_output = stdout.decode('utf-8').strip()
            logger.debug(f"{node['name']} df output:\n{df_output}")

            over_threshold = []

            for line in df_output.split('\n'):
                # Skip header line and empty lines
                if not line.strip() or line.startswith('Filesystem'):
                    continue

                parts = line.split()
                if len(parts) < 6:
                    continue

                # Get usage percentage (column 4, includes % sign)
                usage_str = parts[4].rstrip('%')
                try:
                    usage_pct = float(usage_str)
                except ValueError:
                    continue

                # Get mount point (last column)
                mount_point = parts[5]
                if _is_platform_managed_rescue_root(parts[0], mount_point):
                    continue

                # Skip /tmp/isomount* directories - these are temporary ISO mount points
                # 100% usage is normal when an upgrade ISO is mounted
                if mount_point.startswith('/tmp/isomount'):
                    logger.debug(f"{node['name']}: Skipping {mount_point} (ISO mount point)")
                    continue

                # Skip /data/services/oci_repo/boot-disk - this is the boot disk mount point
                # High usage is expected and normal for this directory
                if mount_point == '/data/services/oci_repo/boot-disk':
                    logger.debug(f"{node['name']}: Skipping {mount_point} (boot disk mount point)")
                    continue

                # Check if usage >= threshold (80%; see _disk_usage_threshold)
                if usage_pct >= _disk_usage_threshold(mount_point, getattr(self, "version", None)):
                    over_threshold.append((mount_point, usage_pct))
                    logger.warning(f"{node['name']}: {mount_point} is at {usage_pct}% usage")

            if over_threshold:
                # Sort by usage percentage (highest first)
                over_threshold.sort(key=lambda x: x[1], reverse=True)
                error_msg = f"Found {len(over_threshold)} director{'y' if len(over_threshold) == 1 else 'ies'} over 80% usage"
                return False, over_threshold, error_msg

            logger.info(f"{node['name']}: All directories under the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+)")
            return True, [], ""

        except subprocess.TimeoutExpired:
            error_msg = "Command timeout while checking disk space"
            logger.error(f"{node['name']}: {error_msg}")
            return False, [], error_msg
        except Exception as e:
            error_msg = f"Unexpected error checking disk space: {str(e)}"
            logger.exception(f"{node['name']}: {error_msg}")
            return False, [], error_msg

    def check_eventmonitoring_logs(self, node):
        """
        Check for large eventmonitoring log files (>= 1G).
        This check is only performed for versions below 4.1.1.
        Returns: (is_healthy, large_files, error_message)
        
        Args:
            node: Node dictionary with 'name' and 'ip'
        
        Returns:
            tuple: (bool, list, str) - (is_healthy, list of large file sizes, error_msg)
        """
        import subprocess

        try:
            logger.info(f"Checking eventmonitoring logs on {node['name']}")

            # Check for files >= 1G in /logs/k8_infra/eventmonitoring
            check_cmd = self.build_ssh_command(node['ip'], "ls -lh /logs/k8_infra/eventmonitoring | awk '{print $5}' | grep -E '^[0-9.]+G'")
            process = subprocess.Popen(check_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=30)

            # Parse output
            output = stdout.decode('utf-8').strip()

            # If we got output, it means files >= 1G were found
            if output:
                large_files = [line.strip() for line in output.split('\n') if line.strip()]
                error_msg = f"Found {len(large_files)} eventmonitoring log file(s) >= 1G"
                logger.warning(f"{node['name']}: {error_msg}: {', '.join(large_files)}")
                return False, large_files, error_msg

            # No large files found
            logger.info(f"{node['name']}: No eventmonitoring log files >= 1G detected")
            return True, [], ""

        except subprocess.TimeoutExpired:
            error_msg = "Command timeout while checking eventmonitoring logs"
            logger.error(f"{node['name']}: {error_msg}")
            return False, [], error_msg
        except Exception as e:
            error_msg = f"Unexpected error checking eventmonitoring logs: {str(e)}"
            logger.exception(f"{node['name']}: {error_msg}")
            return False, [], error_msg

    def discover_nodes(self):
        """Discover all nodes in the ND cluster using sshpass instead of pexpect"""

        try:
            import subprocess
            import shlex

            logger.info("Getting Nexus Dashboard version")
            cmd = self.build_ssh_command(self.nd_ip, "acs version")
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr

            version = None
            if process.returncode == 0:
                output = stdout.decode('utf-8')
                logger.debug("Raw version output: " + output)
                match = re.search(r'Nexus Dashboard\s+(\S+)', output)
                if match:
                    version = match.group(1)
                    self.version = version  # Store version for later use
                    logger.info(f"Nexus Dashboard version: {version}")
                else:
                    version = output.strip()
                    self.version = version  # Store version for later use
                    logger.info(f"Nexus Dashboard version info: {version}")
            else:
                logger.warning("Could not determine Nexus Dashboard version")

            # Try a direct approach for getting node information
            logger.info("Getting Nexus Dashboard node information")
            cmd = self.build_ssh_command(self.nd_ip, "acs show nodes")
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr

            node_output = ""
            if process.returncode == 0:
                node_output = stdout.decode('utf-8')

            # Parse the node output
            logger.debug("Node output to parse: " + node_output)
            self.nodes = self._parse_node_output(node_output)
            if not self.nodes:
                logger.info("'acs show nodes' gave no nodes; trying 'acs cluster all' (ND 2.1)")
                process = _run_bounded(self.build_ssh_command(self.nd_ip, "acs cluster all"))
                if process.returncode == 0:
                    converted = acs_cluster_all_to_show_nodes(process.stdout.decode('utf-8', 'replace'))
                    logger.debug("Converted 'acs cluster all' output: " + converted)
                    self.nodes = self._parse_node_output(converted)
                    nd21_version = _nd21_version_from_node_table(converted)
                    if nd21_version:
                        self.version = nd21_version
            self.discovered_nodes = [dict(node) for node in self.nodes]

            # If we didn't get any nodes, inform the user instead of using hardcoded values
            if not self.nodes:
                logger.warning("No nodes were discovered from the Nexus Dashboard")
                print(f"{FAIL} Unable to discover nodes from Nexus Dashboard.")
                print("Please check that the node discovery command 'acs show nodes' (ND 2.1: 'acs cluster all') works correctly.")
                print("If this issue persists, contact Cisco TAC for assistance.")

            return self.nodes

        except Exception as e:
            logger.error(f"Error discovering nodes: {str(e)}")
            logger.warning("Node discovery failed due to an error")
            print(f"{FAIL} Node discovery failed: {str(e)}")
            print("Please verify your SSH connection is working and you have proper permissions.")
            return []

    def _parse_node_output(self, output):
        """Parse the output of 'acs show nodes' command in box-drawing format"""
        nodes = []
        logger.info("Parsing node information...")

        # Parse line by line to handle multi-line format
        lines = output.strip().splitlines()
        node_dict = {}
        current_node_name = None

        for line in lines:
            # Skip header line
            if "NAME (*=SELF)" in line:
                logger.debug(f"Skipping header line: {line[:50]}...")
                continue

            # Skip table border lines (lines that are primarily + and - characters)
            # These look like: +--------------------+----------------+----------+
            stripped = line.strip()
            if stripped and all(c in '+-─═│┌┐└┘├┤┬┴┼' for c in stripped):
                logger.debug(f"Skipping table border line: {line[:50]}...")
                continue

            # Skip horizontal separator lines between nodes
            if '──────────' in line or '----------' in line:
                logger.debug(f"Skipping horizontal separator: {line[:50]}...")
                continue

            # Check if this line has node data (contains │ or ¦ or any vertical bar-like character)
            # Look for any character that could be a vertical separator (ord 166, 124, 9474, etc.)
            has_separator = False
            delimiter = None
            for char in ['│', '¦', '|']:  # Box drawing, broken bar, pipe
                if char in line:
                    has_separator = True
                    delimiter = char
                    break

            if not has_separator:
                # Try to find any vertical bar-like character by checking character codes
                for char in line:
                    if ord(char) in [124, 166, 9474, 9475, 9476]:  # |, ¦, │, ╡, ╢
                        has_separator = True
                        delimiter = char
                        break

            if not has_separator:
                logger.debug(f"No separator found in line: {line[:50]}...")
                continue

            logger.debug(f"Processing line with delimiter '{delimiter}' (ord={ord(delimiter)}): {line[:60]}...")

            # Split by the delimiter
            parts = [p.strip() for p in line.split(delimiter)]

            # Filter out empty parts
            parts = [p for p in parts if p]

            # Debug: log the parts after filtering
            if parts:
                logger.debug(f"Filtered parts ({len(parts)}): {parts}")

            # Skip lines that are all dashes (separator between nodes)
            # These look like: ¦ ------------------ ¦ -------------- ¦ -------- ¦
            if parts and all(all(c == '-' for c in p) for p in parts):
                logger.debug(f"Skipping separator line with all dashes")
                continue

            # Need at least 7 parts: name, serial, version, role, datanet, mgmtnet, status
            # OR could be continuation line with just datanet and mgmtnet
            if len(parts) >= 7:
                # This is a full node line with any role (Master, Worker, Standby, etc.)
                node_name = parts[0].replace('*', '').strip()
                serial = parts[1].strip()
                version = parts[2].strip()
                role = parts[3].strip()
                data_network = parts[4].strip()
                mgmt_network = parts[5].strip()
                status = parts[6].strip()

                logger.debug(f"Checking node: name={node_name}, role={role}, status={status}")

                # Accept all roles (Master, Worker, Standby, etc.) - no role filtering
                if node_name:
                    current_node_name = node_name
                    logger.debug(f"Processing node: {node_name} (role={role})")

                    # Create or update node record
                    if node_name not in node_dict:
                        node_dict[node_name] = {
                            "name": node_name,
                            "serial": serial,
                            "version": version,
                            "role": role,
                            "datanetwork": [],
                            "mgmtnetwork": [],
                            "status": status
                        }
                        logger.debug(f"Created node entry for: {node_name}")

                    # Collect network addresses (skip placeholders like 0.0.0.0/0 and ::/0)
                    if data_network and data_network not in ["0.0.0.0/0", "::/0"]:
                        node_dict[node_name]["datanetwork"].append(data_network)
                        logger.debug(f"Added data network {data_network} to {node_name}")
                    if mgmt_network and mgmt_network not in ["0.0.0.0/0", "::/0"]:
                        node_dict[node_name]["mgmtnetwork"].append(mgmt_network)
                        logger.debug(f"Added mgmt network {mgmt_network} to {node_name}")

            elif len(parts) >= 2 and current_node_name:
                # This might be a continuation line with just network addresses
                # These lines have empty fields followed by the IP addresses
                # Format: │  │  │  │  │ 2001:6114:114::14/64 │ 2001:420:28e:2023::111:604/64 │  │

                # Find non-empty parts that look like IP addresses
                _placeholder_cidrs = {"0.0.0.0/0", "::/0"}
                _ip_parts = [
                    (idx, p) for idx, p in enumerate(parts)
                    if p and ('.' in p or ':' in p) and '/' in p and p not in _placeholder_cidrs
                ]
                for list_pos, (part_index, part) in enumerate(_ip_parts):
                    # Assign first encountered IP to datanetwork, second to mgmtnetwork
                    if list_pos == 0:
                        node_dict[current_node_name]["datanetwork"].append(part)
                    else:
                        node_dict[current_node_name]["mgmtnetwork"].append(part)

        # Convert node_dict to list and select primary IPs
        for node_name, node_data in node_dict.items():
            # Prefer IPv6 if available, fallback to IPv4
            # For datanetwork: use first non-placeholder address
            if node_data["datanetwork"]:
                node_data["datanetwork"] = node_data["datanetwork"][0]
            else:
                node_data["datanetwork"] = "unknown"

            # For mgmtnetwork: use first non-placeholder address
            if node_data["mgmtnetwork"]:
                node_data["mgmtnetwork"] = node_data["mgmtnetwork"][0]
            else:
                node_data["mgmtnetwork"] = "unknown"

            # Extract IP address from mgmt network field
            if '/' in node_data["mgmtnetwork"]:
                node_data["ip"] = node_data["mgmtnetwork"].split('/')[0].strip()
            else:
                node_data["ip"] = node_data["mgmtnetwork"].strip()

            nodes.append(node_data)
            logger.debug(f"Added node: {node_data}")

        logger.info(f"Parsed {len(nodes)} nodes from output")
        return nodes

    def get_node_model_and_role(self, node):
        """
        Get ND node model
        Returns: (node_mode, node_role, error_message)

        Args:
            node: node IP

        Returns:
            tuple: (str, str, str) - (node_model, node_role, error_msg)
        """
        logger.info(f"Checking node model and role on {node['name']}")
        system_config, error_msg = self.get_system_config(node)
        if error_msg:
            logger.error(f"{node['name']}: {error_msg}")
            return "", "", error_msg

        model = system_config.get("model")
        role = system_config.get("nodeRole")
        if not model or not role:
            error_msg = f"Failed to get node role or model: role={role}, model={model}"
            logger.error(f"{node['name']}: {error_msg}")
            return "", "", error_msg

        return model, role, ""

    def verify_node_storage(self, node):
        """
        Check if node has storage disks as per the hardware specification.
        Returns: (is_healthy, error_message, storage_output)

        Args:
            node: node IP

        Returns:
            tuple: (bool, str, str) - (is_healthy, error_msg, storage_output)
        """
        model, role, error_msg = self.get_node_model_and_role(node)
        if error_msg != "":
            logger.warning(f"[Storage] {node['name']}: Failed to get model/role: {error_msg}")
            return False, error_msg, ""
        
        logger.debug(f"[Storage] {node['name']}: model={model}, role={role}")
        supported_models = [
            m.casefold() for m in ["SE-NODE-G2", "ND-NODE-L4", "ND-NODE-L4T"]
        ]

        if model.strip().casefold() not in supported_models:
            logger.info(f"Skipping node storage check for model {model}")
            return True, "", ""

        try:
            logger.info(f"Checking node storage devices on {node['name']}")
            cmd = self.build_ssh_command(node["ip"], "acs verify storage")
            masked_cmd = cmd.replace(self.password, "********")
            logger.debug(f"[Storage] Executing command: {masked_cmd}")
            process = subprocess.Popen(
                cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate(timeout=30)
            
            # Always capture stdout - it contains the output even when return code is non-zero
            storage_output = stdout.decode("utf-8").strip()
            logger.debug(f"[Storage] {node['name']} return code: {process.returncode}, stdout ({len(storage_output)} chars):\n{storage_output}")
            
            # If command completely failed (e.g., command not found, permission denied)
            if process.returncode != 0 and not storage_output:
                stderr_msg = stderr.decode('utf-8').strip()
                error_msg = f"Failed to execute storage check: {stderr_msg if stderr_msg else 'Unknown error'}"
                logger.error(f"[Storage] Command failed with return code {process.returncode}: {error_msg}")
                return False, error_msg, ""
            
            # Now check the output for storage errors (even if returncode is non-zero)
            failed = next(
                (
                    line
                    for line in storage_output.splitlines()
                    if line.startswith("Error:")
                ),
                None,
            )
            if failed:
                logger.info(f"[Storage] Detected failure line: {failed}")
                error_msg = f"Storage device check failed. "
                if "HDD" in failed:
                    error_msg += "One or more HDD disks are missing"
                if "SSD" in failed:
                    error_msg += "One or more SSD disks are missing"
                if "NVME" in failed:
                    error_msg += "NVME disk is missing"

                if role.strip().casefold() == "worker":
                    error_msg += "\nYou can ignore this failure as its on secondary node but please note you MUST NOT use this node as primary node."
                logger.error(f"{node['name']}: {error_msg}")
                logger.info(f"[Storage] Returning failure with storage_output length: {len(storage_output)}")
                return False, error_msg, storage_output

            return True, "", storage_output

        except subprocess.TimeoutExpired:
            error_msg = "Command timeout while checking disk space"
            logger.error(f"{node['name']}: {error_msg}")
            return False, error_msg, ""
        except Exception as e:
            error_msg = f"Unexpected error checking disk space: {str(e)}"
            logger.exception(f"{node['name']}: {error_msg}")
            return False, error_msg, ""


class TechSupportManager:
    """Manages the selection and generation of tech supports"""
    
    def __init__(self, node_manager):
        """Initialize with the node manager"""
        self.node_manager = node_manager
        self.tech_dir = "/techsupport"  # Standard ND tech support location

    def list_techsupport_files(self, node):
        """List tech support files on a node without user interaction"""
        logger.info(f"Listing tech support files for node {node['name']}")
        
        # Skip inactive nodes
        if node.get('status', '').lower() != 'active':
            logger.warning(f"Skipping tech support listing for inactive node {node['name']}")
            return []
        
        try:
            import subprocess
            import shlex
            
            # Get file listing with a SINGLE command that includes all info we need
            # Format: timestamp size path
            # Match system-ts, all-ts, and plain ts files (ND 2.x uses '-ts-' without prefix)
            cmd = self.node_manager.build_ssh_command(node['ip'], f"find {self.tech_dir} \\( -name '*-system-ts-*.tgz' -o -name '*-all-ts-*.tgz' -o -name '*-ts-*.tgz' \\) -type f -printf '%T@ %s %p\\n' | sort -nr")
            
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr
            
            output = stdout.decode('utf-8')
            
            # Process the output with all file details at once
            display_info = []
            for line in output.strip().split('\n'):
                if not line.strip():
                    continue
                    
                parts = line.split(' ', 2)  # Split into timestamp, size, and path
                if len(parts) >= 3:
                    timestamp, size, filepath = parts
                    filename = os.path.basename(filepath)
                    
                    # Format the size in human-readable format
                    size_bytes = int(size)
                    human_size = self._format_size(size_bytes)
                    
                    # Format the timestamp (Unix timestamp) to human-readable date
                    try:
                        date_obj = datetime.fromtimestamp(float(timestamp))
                        date_str = date_obj.strftime('%Y-%m-%d %H:%M:%S')
                    except:
                        date_str = "Unknown date"
                    
                    display_info.append({
                        "path": filepath,
                        "name": filename,
                        "size": human_size,
                        "date": date_str
                    })
            
            logger.info(f"Found {len(display_info)} tech support files for node {node['name']}")
            return display_info
                
        except Exception as e:
            logger.exception(f"Error listing tech support files for node {node['name']}: {str(e)}")
            return []

    def select_techsupport(self, node):
        """Select an existing tech support file on a node using optimized sshpass method"""
        logger.info(f"Selecting tech support for node {node['name']}")
        
        print(f"\nChecking tech support files for node {node['name']}...")
        
        try:
            import subprocess
            import shlex
            
            # Get file listing with a SINGLE command that includes all info we need
            # Format: timestamp size path
            # Match system-ts, all-ts, and plain ts files (ND 2.x uses '-ts-' without prefix)
            cmd = self.node_manager.build_ssh_command(node['ip'], f"find {self.tech_dir} \\( -name '*-system-ts-*.tgz' -o -name '*-all-ts-*.tgz' -o -name '*-ts-*.tgz' \\) -type f -printf '%T@ %s %p\\n' | sort -nr")
            
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr
            
            output = stdout.decode('utf-8')
            
            # Process the output with all file details at once
            display_info = []
            for line in output.strip().split('\n'):
                if not line.strip():
                    continue
                    
                parts = line.split(' ', 2)  # Split into timestamp, size, and path
                if len(parts) >= 3:
                    timestamp, size, filepath = parts
                    filename = os.path.basename(filepath)
                    
                    # Format the size in human-readable format
                    size_bytes = int(size)
                    human_size = self._format_size(size_bytes)
                    
                    # Format the timestamp (Unix timestamp) to human-readable date
                    try:
                        date_obj = datetime.fromtimestamp(float(timestamp))
                        date_str = date_obj.strftime('%Y-%m-%d %H:%M:%S')
                    except:
                        date_str = "Unknown date"
                    
                    display_info.append({
                        "path": filepath,
                        "name": filename,
                        "size": human_size,
                        "date": date_str
                    })
            
            # If we found files, display them to the user
            if display_info:
                # Display files for selection
                print(f"\nTech support files available on {node['name']} ({node['ip']}):\n")
                print()
                for idx, file_info in enumerate(display_info, 1):
                    print(f"{idx}. {file_info['name']}")
                    print(f"   Size: {file_info['size']}, Created: {file_info['date']}")
                
                # Ask user to select a file
                while True:
                    try:
                        range_str = str(len(display_info)) if len(display_info) == 1 else f"1-{len(display_info)}"
                        choice = input(f"\nSelect tech support file for {node['name']} ({range_str}, or 0 to skip): ")
                        if choice == '0':
                            print(f"Skipping node {node['name']}.")
                            return None
                            
                        idx = int(choice) - 1
                        if 0 <= idx < len(display_info):
                            selected_file = display_info[idx]["path"]
                            print(f"Selected: {display_info[idx]['name']}")
                            return selected_file
                        else:
                            print(f"Please enter a number between 0 and {len(display_info)}")
                    except ValueError:
                        print("Please enter a valid number")
            else:
                print(f"\nNo tech support files found on {node['name']}.")
                print(f"Would you like to generate a new tech support? (y/n)")
                choice = input("> ")
                
                if choice.lower() == 'y':
                    tech_support_path = self.generate_techsupport(node)
                    return tech_support_path
                else:
                    print(f"Skipping node {node['name']}.")
                    return None
            
        except Exception as e:
            logger.exception(f"Error selecting tech support for node {node['name']}: {str(e)}")
            print(f"Error listing tech support files: {str(e)}")
            print(f"Would you like to generate a new tech support? (y/n)")
            choice = input("> ")
            
            if choice.lower() == 'y':
                tech_support_path = self.generate_techsupport(node)
                return tech_support_path
            else:
                print(f"Skipping node {node['name']}.")
                return None
                
        return None

    def _format_size(self, size_bytes):
        """Format file size in human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} PB"
    
    def generate_techsupport(self, node):
        """Generate a new tech support file on a node using sshpass instead of pexpect"""
        logger.info(f"Generating tech support for node {node['name']}")
        
        # Skip inactive nodes
        if node.get('status', '').lower() != 'active':
            logger.warning(f"Skipping tech support generation for inactive node {node['name']}")
            return None
        
        try:
            import subprocess
            import shlex
            
            # Get current timestamp before generating tech support
            cmd_timestamp = self.node_manager.build_ssh_command(node['ip'], "date '+%Y-%m-%dT%H-%M-%S'")
            process = _run_bounded(cmd_timestamp)
            stdout, stderr = process.stdout, process.stderr
            
            if process.returncode != 0:
                logger.error(f"Failed to get timestamp on {node['name']}: {stderr.decode('utf-8')}")
            
            pre_command_timestamp = stdout.decode('utf-8').strip()
            logger.info(f"Pre-command timestamp for {node['name']}: {pre_command_timestamp}")
            
            # Generate a new tech support directly in the standard location
            logger.info(f"Generating tech support on {node['name']}...")
            print(f"Starting tech support collection on {node['name']}. This may take several minutes...")
            
            # Get the appropriate tech support command based on ND version
            techsupport_cmd = self.node_manager.get_techsupport_command()
            logger.info(f"Using tech support command: {techsupport_cmd}")
            
            # Command to generate tech support
            cmd = self.node_manager.build_ssh_command(node['ip'], techsupport_cmd)
            process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=900)  # 15 minute timeout
            
            # Decode output for analysis
            stdout_text = stdout.decode('utf-8')
            stderr_text = stderr.decode('utf-8')
            
            # Check for immediate command failures
            if process.returncode != 0:
                logger.error(f"Tech support command failed on {node['name']} with return code {process.returncode}")
                logger.error(f"Command output: {stdout_text}")
                logger.error(f"Command error: {stderr_text}")
                
                # Check for specific error patterns that indicate immediate failure
                if "unrecognized arguments" in stderr_text or "error: unrecognized arguments" in stdout_text:
                    print(f"{FAIL} Tech support command failed on {node['name']}: Invalid command arguments")
                    print(f"Error: {stderr_text.strip()}")
                    print(f"This indicates the ND version detection may be incorrect or the command syntax has changed.")
                    return None
                elif "usage:" in stderr_text or "usage:" in stdout_text:
                    print(f"{FAIL} Tech support command failed on {node['name']}: Command usage error")
                    print(f"Error: {stderr_text.strip()}")
                    return None
                else:
                    print(f"{FAIL} Tech support command failed on {node['name']}: {stderr_text.strip()}")
                    return None
            
            # Check for known success indicators in the output
            if "Started: TS collection" in stdout_text or "TS collection" in stdout_text:
                logger.info(f"Tech support command executed successfully on {node['name']}")
                print(f"Tech support collection started successfully on {node['name']}")
                logger.debug(f"Tech support success output: {stdout_text.strip()}")
            elif stdout_text.strip():
                # If there's output but no clear success indicator, log it for debugging
                logger.warning(f"Tech support command output on {node['name']}: {stdout_text.strip()}")
                print(f"Tech support command executed on {node['name']}, output: {stdout_text.strip()}")
                print(f"Checking for file generation...")
            else:
                # No output at all might indicate a problem
                logger.warning(f"No output from tech support command on {node['name']}")
                print(f"Tech support command executed on {node['name']} with no output, checking for file generation...")
            
            # Wait and retry loop to wait for the tech support to be generated
            # Monitor file size growth - continue waiting as long as the file is actively growing
            retry_interval = 30  # Check for new files every 30 seconds
            stale_check_interval = 5  # Once size stops increasing, verify every 5 seconds
            max_stale_checks = 3  # Maximum consecutive checks with no size increase (at 5-second intervals = 15 seconds total)
            max_retry_attempts = 40  # Maximum retries when file exists and is growing (40 * 30s = 20 minutes)
            # Upstream bug fix: ND 4.3.1 publishes the archive only after 2-5 minutes
            # ("TS collection may take 15-20 minutes"), so 2.5 minutes failed live.
            max_initial_attempts = 20  # Maximum retries if file never appears (20 * 30s = 10 minutes)
            
            logger.info(f"Waiting for tech support generation to complete on {node['name']}...")
            # Don't print to console - we'll show status when file is detected
            
            # Record all existing tech support files to detect new ones
            # Match system-ts, all-ts, and plain ts files for this node (ND 2.x uses '-ts-' without prefix)
            cmd_existing = self.node_manager.build_ssh_command(node['ip'], f"find {self.tech_dir} \\( -name '*-system-ts-{node['name']}*' -o -name '*-all-ts-{node['name']}*' -o -name '*-ts-{node['name']}*' \\) -name '*.tgz' -type f -printf '%T@ %p\\n'")
            process = _run_bounded(cmd_existing)
            stdout, stderr = process.stdout, process.stderr
            
            existing_tech_support_files = []
            if process.returncode == 0:
                for line in stdout.decode('utf-8').strip().split('\n'):
                    if line.strip():
                        parts = line.split(' ', 1)
                        if len(parts) == 2:
                            _, filepath = parts
                            existing_tech_support_files.append(filepath)
                            logger.debug(f"Existing tech support file: {filepath}")
            
            # Now wait and look for a new file with timestamp AFTER our pre_command_timestamp
            found_tech_support = None
            tracked_file = None  # Track which file we're monitoring for size changes
            last_size = 0
            stale_count = 0  # Count consecutive checks with no size increase
            retry_number = 0
            
            while True:
                # Always wait the full retry_interval (30 seconds) between checks
                # We'll do rapid verification at 5-second intervals only when size stops increasing
                time.sleep(retry_interval)
                retry_number += 1
                
                logger.info(f"Tech support check attempt {retry_number} for {node['name']}")
                # Don't print status here - we'll print more meaningful status in the loop below
                
                # Check if we should give up early (file never appeared)
                # Do this check at the top of the loop so it's not skipped by continue statements
                if tracked_file is None and retry_number >= max_initial_attempts:
                    # No file appeared after initial attempts (2.5 minutes), likely a failure
                    logger.error(f"No new tech support file appeared on {node['name']} after {retry_number} checks ({retry_number * retry_interval / 60:.1f} minutes)")
                    print(f"{FAIL} Tech support generation failed on {node['name']} - no new file detected after {retry_number * retry_interval / 60:.1f} minutes.")
                    return None
                
                # Check if we've exceeded absolute maximum retries (file exists but taking too long)
                if tracked_file is not None and retry_number >= max_retry_attempts:
                    logger.error(f"Tech support generation exceeded maximum wait time ({max_retry_attempts * retry_interval / 60:.1f} minutes) for {node['name']}")
                    print(f"{FAIL} Tech support generation timed out after {max_retry_attempts * retry_interval / 60:.1f} minutes on {node['name']}")
                    print(f"File was found but did not complete within the expected timeframe.")
                    return None
                
                # Get the current date part for identifying today's tech supports
                cmd_date = self.node_manager.build_ssh_command(node['ip'], "date '+%Y-%m-%d'")
                process = _run_bounded(cmd_date)
                stdout, stderr = process.stdout, process.stderr
                
                if process.returncode != 0:
                    logger.warning(f"Failed to get current date on {node['name']} (retry {retry_number})")
                    continue
                    
                current_date = stdout.decode('utf-8').strip()
                date_prefix = f"{current_date}T"
                
                # Determine the tech support file pattern based on ND version
                # Version 4.x and later use "all-ts", earlier versions use "system-ts"
                # ND 2.x uses plain "-ts-" without system/all prefix
                techsupport_cmd = self.node_manager.get_techsupport_command()
                if "collect -s system" in techsupport_cmd:
                    ts_pattern = f"*-system-ts-{node['name']}*"
                    ts_type = "system-ts"
                else:
                    ts_pattern = f"*-all-ts-{node['name']}*"
                    ts_type = "all-ts"
                
                # Also search for plain '-ts-' pattern (ND 2.x format) and require .tgz extension
                ts_pattern_plain = f"*-ts-{node['name']}*"
                
                # List all tech support files, sorted by timestamp (newest first)
                cmd = self.node_manager.build_ssh_command(node['ip'], f"find {self.tech_dir} \\( -name '{ts_pattern}' -o -name '{ts_pattern_plain}' \\) -name '*.tgz' -type f -printf '%T@ %s %p\\n' | sort -nr")
                logger.debug(f"Looking for tech support files with pattern: {ts_pattern} or {ts_pattern_plain}")
                process = _run_bounded(cmd)
                stdout, stderr = process.stdout, process.stderr
                
                if process.returncode != 0 or not stdout:
                    logger.warning(f"Failed to list tech support files on {node['name']} (retry {retry_number})")
                    continue
                
                ts_files = stdout.decode('utf-8').strip().split('\n')
                
                # First look for a tech support that is NOT in our existing list
                # AND has a timestamp in the filename AFTER our pre_command_timestamp
                current_check_size = 0  # Track the size of the file we're checking this iteration
                for ts_file in ts_files:
                    if not ts_file.strip():
                        continue
                        
                    parts = ts_file.split(' ', 2)
                    if len(parts) < 3:
                        continue
                    
                    # Parse timestamp, size, and filepath
                    _, size, filepath = parts
                    size_bytes = int(size)
                    
                    # Skip files that were in our existing list 
                    if filepath in existing_tech_support_files:
                        logger.debug(f"Skipping existing tech support: {filepath}")
                        continue
                    
                    filename = os.path.basename(filepath)
                    logger.debug(f"Found potential new tech support: {filename}, size: {size_bytes} bytes")
                    
                    # Extract timestamp from filename - format like 2025-05-04T21-09-06Z-system-ts-nd2.tgz or 2025-05-04T21-09-06Z-all-ts-nd2.tgz
                    # ND 2.x uses plain '-ts-' format like 2026-05-19T16-39-54Z-ts-NDO2.SJHH-NDO.case.local.tgz
                    # Determine which ts_type variant is in this filename
                    if f'-{ts_type}-' in filename:
                        actual_ts_type = ts_type
                    elif '-ts-' in filename:
                        actual_ts_type = 'ts'
                    else:
                        actual_ts_type = None
                    
                    if date_prefix in filename and actual_ts_type:
                        # Extract just the timestamp part before the ts type marker
                        ts_part = filename.split(f'-{actual_ts_type}-')[0]
                        
                        # Handle the Z part if present
                        if 'Z' in ts_part:
                            ts_part = ts_part.split('Z')[0]
                        
                        # Format pre_command_timestamp to match the format in the filename (remove seconds)
                        pre_timestamp_nosec = pre_command_timestamp.rsplit('-', 1)[0] if pre_command_timestamp else ""
                        
                        logger.debug(f"Comparing ts_part: {ts_part} with pre_timestamp: {pre_timestamp_nosec}")
                        
                        # Explicitly compare the timestamp string lexicographically
                        if pre_timestamp_nosec and ts_part > pre_timestamp_nosec:
                            logger.info(f"Found new tech support with timestamp after command: {filename}")
                            
                            # Track this file for size monitoring
                            if tracked_file is None:
                                tracked_file = filepath
                                last_size = size_bytes
                                logger.info(f"Started tracking tech support file: {filepath}, initial size: {size_bytes} bytes")
                                print(f"Found tech support file being generated on {node['name']}, monitoring for completion...")
                                # Skip size comparison on first detection - we need to wait for next check
                                break
                            
                            # Update current check size
                            current_check_size = size_bytes
                            
                            # If this is the file we're tracking, check if size has grown
                            if tracked_file == filepath:
                                if size_bytes > last_size:
                                    # Size is increasing - file is still being generated
                                    size_increase = size_bytes - last_size
                                    logger.info(f"Tech support file size increased from {last_size} to {size_bytes} bytes (+{size_increase} bytes)")
                                    print(f"Tech support still generating on {node['name']}: {size_bytes / (1024**3):.2f} GB (+{size_increase / (1024**2):.1f} MB)...")
                                    last_size = size_bytes
                                    stale_count = 0  # Reset stale counter since size increased
                                elif size_bytes == last_size:
                                    # Size hasn't changed - perform rapid verification immediately
                                    logger.info(f"Tech support file size unchanged at {size_bytes} bytes, performing rapid verification")
                                    print(f"File size stable on {node['name']}, performing verification checks...")
                                    
                                    # Perform 3 rapid verification checks at 5-second intervals (15 seconds total)
                                    verification_stable = True
                                    for verify_check in range(max_stale_checks):
                                        time.sleep(stale_check_interval)
                                        
                                        cmd_size = self.node_manager.build_ssh_command(node['ip'], f"stat -c %s {filepath}")
                                        process = _run_bounded(cmd_size)
                                        stdout, stderr = process.stdout, process.stderr
                                        
                                        if process.returncode != 0:
                                            logger.warning(f"Failed to get file size for verification check {verify_check + 1} on {filepath}")
                                            verification_stable = False
                                            break
                                        
                                        try:
                                            verify_size = int(stdout.decode('utf-8').strip())
                                            logger.info(f"Verification check {verify_check + 1}/{max_stale_checks}: size = {verify_size} bytes")
                                            
                                            if verify_size != size_bytes:
                                                # Size changed during verification - still generating
                                                logger.info(f"Size changed during verification ({size_bytes} -> {verify_size}), file still generating")
                                                print(f"Tech support still generating on {node['name']}, continuing to monitor...")
                                                last_size = verify_size
                                                stale_count = 0
                                                verification_stable = False
                                                break
                                        except (ValueError, TypeError) as e:
                                            logger.warning(f"Error parsing file size during verification: {str(e)}")
                                            verification_stable = False
                                            break
                                    
                                    # If all 3 verification checks showed stable size, file is complete
                                    if verification_stable:
                                        logger.info(f"Tech support file confirmed complete after {max_stale_checks} consecutive stable checks at {stale_check_interval}-second intervals")
                                        print(f"Tech support generation confirmed complete on {node['name']}")
                                        found_tech_support = filepath
                                        break
                                    # If verification failed (size changed), we'll continue the outer loop for next 30-second check
                            break  # Exit the for loop since we found our tracked file
                
                # If we found a new tech support with proper timestamp and stable size, we're done
                if found_tech_support:
                    break
                
                # Note: We no longer need a separate stale check here because we perform
                # immediate rapid verification when size stops increasing (handled in the file checking loop above)
                    
                # Log elapsed time for debugging but don't print to console (too verbose)
                elapsed_time = retry_number * retry_interval / 60
                if tracked_file:
                    logger.debug(f"Tech support generation in progress on {node['name']} ({elapsed_time:.1f} minutes elapsed)")
                else:
                    logger.debug(f"Waiting for tech support file to appear on {node['name']} ({elapsed_time:.1f} minutes elapsed)")
            
            # We should only get here if found_tech_support is set
            if not found_tech_support:
                logger.error(f"Unexpected state: exited monitoring loop without finding tech support on {node['name']}")
                return None
            
            # Calculate total elapsed time
            elapsed_time = retry_number * retry_interval / 60
            
            # Verify the tech support exists and has non-zero size
            cmd = self.node_manager.build_ssh_command(node['ip'], f"test -s {found_tech_support} && echo 'exists' || echo 'not found'")
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr
            
            if "exists" in stdout.decode('utf-8'):
                print(f"{PASS} Tech support generated on {node['name']}: {found_tech_support}")
                logger.info(f"Generation took approximately {elapsed_time:.1f} minutes")
                
                # Final check - validate the tech support file by looking at its structure
                cmd_validate = self.node_manager.build_ssh_command(node['ip'], f"gzip -t {found_tech_support} && echo 'valid' || echo 'invalid'")
                process = subprocess.Popen(cmd_validate, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stdout, stderr = process.communicate()
                
                if "valid" in stdout.decode('utf-8'):
                    logger.info(f"Tech support file validated successfully")
                    return found_tech_support
                else:
                    logger.error(f"Tech support file validation failed: {stderr.decode('utf-8')}")
                    print(f"Tech support file appears to be corrupt on {node['name']}. Will try to generate a new one.")
                    return None
            else:
                logger.error(f"Tech support file exists but is empty or not readable: {found_tech_support}")
                return None
                    
        except Exception as e:
            logger.exception(f"Error generating tech support on node {node['name']}: {str(e)}")
            return None

# ND 2.1 has no 'acs show nodes'; 'acs cluster all' prints the same facts as a
# transposed table (one row per attribute, one column per node). It is converted
# into the 'acs show nodes' layout so the existing parsers work unchanged.
_CLUSTER_ALL_FIELDS = (
    ("NAME (*=SELF)", "Name"), ("SERIAL", "SerialNumber"), ("VERSION", "FirmwareVersion"),
    ("ROLE", "Role"), ("DATANETWORK", "DataNetwork Subnet"),
    ("MGMTNETWORK", "MgmtNetwork Subnet"), ("STATUS", "Status"),
)


def acs_cluster_all_to_show_nodes(output):
    """Convert 'acs cluster all' output to 'acs show nodes' format ('' if not parseable)."""
    nodes = []
    table = None
    for line in (output or "").splitlines():
        if "\u2502" not in line and "|" not in line:
            continue
        separator = "\u2502" if "\u2502" in line else "|"
        cells = [cell.strip() for cell in line.split(separator)[1:-1]]
        if not cells:
            continue
        if cells[0] == "ATTRIBUTES":
            table = [{} for _ in cells[1:]]
            nodes.extend(table)
            continue
        if table is None:
            continue
        for index, value in enumerate(cells[1:len(table) + 1]):
            table[index][cells[0]] = value
    nodes = [node for node in nodes if node.get("Name")]
    if not nodes:
        return ""
    rows = []
    for node in nodes:
        row = [node.get(source, "") for _, source in _CLUSTER_ALL_FIELDS]
        if node.get("Self", "").lower() == "true":
            row[0] = "*" + row[0]
        rows.append(row)
    headers = [header for header, _ in _CLUSTER_ALL_FIELDS]
    widths = [max([len(headers[i])] + [len(row[i]) for row in rows]) for i in range(len(headers))]

    def border(left, middle, right):
        return left + middle.join("\u2500" * (width + 2) for width in widths) + right

    def cells_line(values):
        return "\u2502" + "\u2502".join(" " + value.ljust(width) + " " for value, width in zip(values, widths)) + "\u2502"

    lines = [border("\u250c", "\u252c", "\u2510"), cells_line(headers), border("\u251c", "\u253c", "\u2524")]
    for position, row in enumerate(rows):
        if position:
            lines.append(cells_line(["-" * width for width in widths]))
        lines.append(cells_line(row))
    lines.append(border("\u2514", "\u2534", "\u2518"))
    return "\n".join(lines) + "\n"


def _nd21_version_from_node_table(output):
    """Use the self node's firmware version for the ND 2.1 controller."""
    versions = []
    for line in output.splitlines():
        fields = [field.strip() for field in line.split("\u2502")[1:-1]]
        if len(fields) < 3 or not re.fullmatch(r"2\.1\.\d+[A-Za-z]*", fields[2]):
            continue
        if fields[0].startswith("*"):
            return fields[2]
        versions.append(fields[2])
    return versions[0] if versions and len(set(versions)) == 1 else None


# Remote workers launched by this run, so Ctrl-C can stop them. A stopped
# controller would otherwise leave a detached worker (and its tech support
# extraction) running in the node's /tmp.
_ACTIVE_REMOTE_WORKERS = {}
_ACTIVE_REMOTE_WORKERS_LOCK = threading.Lock()


def _register_remote_worker(script_manager, node, remove_files):
    with _ACTIVE_REMOTE_WORKERS_LOCK:
        _ACTIVE_REMOTE_WORKERS[node['name']] = (script_manager, node, remove_files)


def _forget_remote_workers():
    with _ACTIVE_REMOTE_WORKERS_LOCK:
        _ACTIVE_REMOTE_WORKERS.clear()


def _stop_remote_workers(timeout=60):
    """Stop every registered remote worker (and remove its files unless debugging)."""
    with _ACTIVE_REMOTE_WORKERS_LOCK:
        entries = list(_ACTIVE_REMOTE_WORKERS.values())
        _ACTIVE_REMOTE_WORKERS.clear()
    if not entries:
        return
    try:
        print(f"Stopping validation workers on {len(entries)} node(s)...")
    except Exception:
        pass
    threads = []
    for script_manager, node, remove_files in entries:
        thread = threading.Thread(target=script_manager.cleanup_node_directory, args=(node,),
                                  kwargs={'remove_files': remove_files}, daemon=True)
        thread.start()
        threads.append(thread)
    deadline = time.time() + timeout
    for thread in threads:
        thread.join(max(0, deadline - time.time()))


class WorkerScriptManager:
    """Manages the deployment and execution of worker scripts on nodes"""
    
    def __init__(self, node_manager):
        """Initialize with the node manager"""
        self.node_manager = node_manager
        self.base_dir = "/tmp/ndpreupgradecheck"
        self.results_dir = os.path.join(os.getcwd(), "final-results")
        
    def deploy_worker_script(self, node, worker_script_content, stagger_delay=0):
        """Optimized worker script deployment - avoids argument length limits"""
        import subprocess
        import shlex
        import time
        import tempfile
        
        # Skip inactive nodes
        if node.get('status', '').lower() != 'active':
            logger.warning(f"Skipping worker script deployment for inactive node {node['name']}")
            return False
        
        # Add stagger delay to spread out parallel SSH connections
        if stagger_delay > 0:
            time.sleep(stagger_delay)
            
        logger.info(f"Deploying worker script to node {node['name']} with optimized single-command approach...")
        
        try:
            script_path = f"{self.base_dir}/nd_worker.py"
            
            # Helper function to execute SSH command with retry logic
            def execute_ssh_with_retry(cmd, description, retries=3, delay=2, timeout=120):
                # All callers use the positive default retry count.
                stdout = stderr = b""
                for attempt in range(retries):
                    if attempt > 0:
                        logger.debug(f"Retry {attempt}/{retries-1} for: {description}")
                        time.sleep(delay * attempt)  # Increasing delay
                    
                    process = _run_bounded(cmd, timeout=timeout)
                    stdout, stderr = process.stdout, process.stderr
                    
                    if process.returncode == 0:
                        return True, stdout.decode('utf-8'), stderr.decode('utf-8')
                    elif "Connection refused" in stderr.decode('utf-8'):
                        logger.debug(f"Connection refused on attempt {attempt + 1}, retrying...")
                        continue
                    else:
                        # Non-connection error, don't retry
                        return False, stdout.decode('utf-8'), stderr.decode('utf-8')
                
                return False, stdout.decode('utf-8'), stderr.decode('utf-8')
            
            # Use SCP for file transfer then SSH for setup - avoids argument length limits
            # Create local temporary file for the worker script
            with MultipleFileManager() as file_manager:
                temp_path = tempfile.mktemp()
                temp_file = file_manager.open(temp_path, 'w')
                temp_file.write(worker_script_content)
                temp_file.flush()
                temp_file.close()
                
                # Step 1: Create directories first
                setup_cmd = f"mkdir -p {self.base_dir} {self.base_dir}/{node['name']} && chmod 755 {self.base_dir} {self.base_dir}/{node['name']}"
                ssh_cmd = self.node_manager.build_ssh_command(node['ip'], setup_cmd)
                
                logger.debug(f"Creating directories on {node['name']}")
                success, stdout, stderr = execute_ssh_with_retry(ssh_cmd, "create directories")
                
                if not success:
                    logger.warning(f"Directory creation failed for {node['name']}: {stderr}")
                    raise Exception(f"Directory setup failed: {stderr}")
                
                # Step 2: Transfer file using SCP with connection multiplexing
                logger.debug(f"Transferring worker script to {node['name']} using optimized SCP")
                scp_cmd = self.node_manager.build_scp_command(temp_path, node['ip'], script_path)
                success, stdout, stderr = execute_ssh_with_retry(scp_cmd, "transfer script", timeout=600)
                
                if not success:
                    logger.debug(f"SCP transfer failed for {node['name']}: {stderr}")
                    raise Exception(f"File transfer failed: {stderr}")
                
                # Step 3: Set permissions and verify in single command
                verify_cmd = f"chmod +x {script_path} && test -f {script_path} && echo 'deployment-complete'"
                ssh_cmd = self.node_manager.build_ssh_command(node['ip'], verify_cmd)
                
                logger.debug(f"Setting permissions and verifying deployment on {node['name']}")
                success, stdout, stderr = execute_ssh_with_retry(ssh_cmd, "finalize deployment")
                
                if success and "deployment-complete" in stdout:
                    logger.info(f"Worker script successfully deployed to node {node['name']} using optimized method")
                    return script_path
                else:
                    logger.warning(f"Deployment verification failed for {node['name']}: {stderr}")
                    raise Exception(f"Deployment verification failed: {stderr}")
                    
        except Exception as e:
            logger.debug(f"Error in optimized deployment for node {node['name']}: {str(e)}")
            # Fall back to original method
            return self._deploy_worker_script_fallback(node, worker_script_content, stagger_delay)
    
    def _deploy_worker_script_fallback(self, node, worker_script_content, stagger_delay=0):
        """Fallback method using the original multi-step deployment approach"""
        import subprocess
        import shlex
        import time
        
        logger.info(f"Using fallback deployment method for node {node['name']}")
        script_path = f"{self.base_dir}/nd_worker.py"
        
        try:
            # Helper function to execute SSH command with retry logic
            def execute_ssh_with_retry(cmd, description, retries=3, delay=2, timeout=120):
                # All callers use the positive default retry count.
                stdout = stderr = b""
                for attempt in range(retries):
                    if attempt > 0:
                        logger.debug(f"Retry {attempt}/{retries-1} for: {description}")
                        time.sleep(delay * attempt)  # Increasing delay
                    
                    process = _run_bounded(cmd, timeout=timeout)
                    stdout, stderr = process.stdout, process.stderr
                    
                    if process.returncode == 0:
                        return True, stdout.decode('utf-8'), stderr.decode('utf-8')
                    elif "Connection refused" in stderr.decode('utf-8'):
                        logger.debug(f"Connection refused on attempt {attempt + 1}, retrying...")
                        continue
                    else:
                        # Non-connection error, don't retry
                        return False, stdout.decode('utf-8'), stderr.decode('utf-8')
                
                return False, stdout.decode('utf-8'), stderr.decode('utf-8')
            
            # Step 1: Create base directory using centralized command builder
            logger.debug(f"Creating base directory for {node['name']}")
            cmd1 = self.node_manager.build_ssh_command(node['ip'], f"mkdir -p {self.base_dir} && chmod 755 {self.base_dir}")
            success, stdout, stderr = execute_ssh_with_retry(cmd1, "create base directory")
            
            if not success:
                logger.error(f"Failed to create base directory on node {node['name']}: {stderr}")
                return False
            
            # Add delay before next SSH connection
            time.sleep(1)
            
            # Step 2: Create node-specific directory using centralized command builder
            logger.debug(f"Creating node-specific directory for {node['name']}")
            node_dir = f"{self.base_dir}/{node['name']}"
            cmd2 = self.node_manager.build_ssh_command(node['ip'], f"mkdir -p {node_dir} && chmod 755 {node_dir}")
            success, stdout, stderr = execute_ssh_with_retry(cmd2, "create node directory")
            
            if not success:
                logger.error(f"Failed to create node directory on {node['name']}: {stderr}")
                return False
            
            # Add delay before SCP
            time.sleep(1)
            
            # Use MultipleFileManager to manage file resources
            with MultipleFileManager() as file_manager:
                # Write script content to a local temp file
                temp_path = tempfile.mktemp()
                temp_file = file_manager.open(temp_path, 'w')
                temp_file.write(worker_script_content)
                temp_file.flush()
                temp_file.close()  # Close file for reading by SCP
                
                # Step 3: Transfer file using optimized SCP with connection multiplexing
                logger.debug(f"Transferring worker script to {node['name']} using SCP")
                scp_cmd = self.node_manager.build_scp_command(temp_path, node['ip'], script_path)
                success, stdout, stderr = execute_ssh_with_retry(scp_cmd, "transfer file", timeout=600)
                
                if not success:
                    error = stderr
                    logger.debug(f"Failed to transfer script to node {node['name']} using SCP: {error}")
                    
                    # Fall back to alternative method using cat
                    logger.debug(f"Falling back to cat method for {node['name']}")
                    time.sleep(1)  # Delay before fallback
                    
                    # Re-open the temp file for reading
                    temp_file = file_manager.open(temp_path, 'r')
                    script_content = temp_file.read()
                    temp_file.close()
                    
                    # Write script content to a safe temp file without newlines escaping
                    safe_temp_path = tempfile.mktemp()
                    safe_temp_file = file_manager.open(safe_temp_path, 'w')
                    safe_temp_file.write(script_content)
                    safe_temp_file.close()
                    
                    cat_cmd = f"cat {safe_temp_path} | {self.node_manager.build_ssh_command(node['ip'], f'cat > {script_path}')}"
                    success, stdout, stderr = execute_ssh_with_retry(cat_cmd, "transfer file using cat", timeout=600)
                    
                    if not success:
                        logger.error(f"Failed to transfer script using cat: {stderr}")
                        return False
                
                # Add delay before next SSH
                time.sleep(1)
                
                # Step 4: Make script executable with centralized command builder
                logger.debug(f"Making script executable on {node['name']}")
                chmod_cmd = self.node_manager.build_ssh_command(node['ip'], f"chmod +x {script_path}")
                success, stdout, stderr = execute_ssh_with_retry(chmod_cmd, "make executable")
                
                if not success:
                    logger.error(f"Failed to make script executable on node {node['name']}: {stderr}")
                    return False
                
                # Add delay before verification
                time.sleep(1)
                
                # Step 5: Verify script exists with centralized command builder
                logger.debug(f"Verifying script exists on {node['name']}")
                verify_cmd = self.node_manager.build_ssh_command(node['ip'], f"test -f {script_path} && echo 'exists' || echo 'missing'")
                success, stdout, stderr = execute_ssh_with_retry(verify_cmd, "verify script exists")
                
                if success and "exists" in stdout:
                    logger.info(f"Worker script successfully deployed to node {node['name']} via fallback method")
                    return script_path
                else:
                    logger.error(f"Script verification failed on {node['name']}: {stderr}")
                    return False
                    
        except Exception as e:
            logger.exception(f"Error in fallback deployment for node {node['name']}: {str(e)}")
            return False
    
    def _execute_ssh_command(self, node, command, mask_password=True):
        """Execute an SSH command on a node using centralized command builder"""
        try:
            # Use centralized SSH command builder with connection multiplexing
            full_cmd = self.node_manager.build_ssh_command(node['ip'], command)
            
            # Create masked version for logs
            if mask_password:
                masked_cmd = full_cmd.replace(self.node_manager.password, "********")
                logger.debug(f"Executing SSH command (masked): {masked_cmd}")
            
            # Execute the command
            process = _run_bounded(full_cmd)
            stdout, stderr = process.stdout, process.stderr
            
            # Return the output
            return stdout.decode('utf-8'), stderr.decode('utf-8'), process.returncode
        except Exception as e:
            logger.error(f"Error executing SSH command: {str(e)}")
            return "", str(e), 1

    def check_python_availability(self, node):
        """Check which Python interpreters are available on the node"""
        logger.debug(f"Checking Python availability on node {node['name']}")
        
        python_interpreters = ['python3', 'python', 'python2']
        available_interpreters = []
        
        for interpreter in python_interpreters:
            try:
                # Use centralized SSH command builder
                cmd = self.node_manager.build_ssh_command(node['ip'], f"which {interpreter} && {interpreter} --version")
                process = _run_bounded(cmd)
                stdout, stderr = process.stdout, process.stderr
                
                if process.returncode == 0:
                    output = stdout.decode('utf-8').strip()
                    available_interpreters.append({
                        'interpreter': interpreter,
                        'path': output.split('\n')[0] if output else 'unknown',
                        'version': output.split('\n')[1] if '\n' in output else 'unknown'
                    })
                    logger.debug(f"Found {interpreter} on {node['name']}: {output}")
                else:
                    logger.debug(f"{interpreter} not found on {node['name']}")
            except Exception as e:
                logger.debug(f"Error checking {interpreter} on {node['name']}: {str(e)}")
        
        return available_interpreters

    def execute_worker_script(self, node, script_path, tech_support_path, operation, stagger_delay=0):
        """Execute the worker script on a node with SSH connection delays and retry logic"""
        import subprocess
        import shlex
        import time
        
        # Skip inactive nodes
        if node.get('status', '').lower() != 'active':
            logger.warning(f"Skipping worker script execution for inactive node {node['name']}")
            return None
        
        # Add stagger delay to spread out parallel SSH connections
        if stagger_delay > 0:
            time.sleep(stagger_delay)
            
        logger.info(f"Executing worker script on node {node['name']} with connection delays...")
        
        try:
            
            # Create a masked version of the password for logging
            masked_password = '********' if self.node_manager.password else ''
            
            # Helper function to execute SSH command with retry logic
            def execute_ssh_with_retry(cmd, description, retries=3, delay=2, timeout=120):
                # All callers use the positive default retry count.
                stdout = stderr = b""
                for attempt in range(retries):
                    if attempt > 0:
                        logger.debug(f"Retry {attempt}/{retries-1} for: {description}")
                        time.sleep(delay * attempt)  # Increasing delay
                    
                    process = _run_bounded(cmd, timeout=timeout)
                    stdout, stderr = process.stdout, process.stderr
                    
                    if process.returncode == 0:
                        return True, stdout.decode('utf-8'), stderr.decode('utf-8')
                    elif "Connection refused" in stderr.decode('utf-8'):
                        logger.debug(f"Connection refused on attempt {attempt + 1}, retrying...")
                        continue
                    else:
                        # Non-connection error, don't retry
                        return False, stdout.decode('utf-8'), stderr.decode('utf-8')
                
                return False, stdout.decode('utf-8'), stderr.decode('utf-8')
            
            # Step 1: Check which Python interpreters are available
            logger.debug(f"Checking Python availability on {node['name']}")
            available_interpreters = self.check_python_availability(node)
            if not available_interpreters:
                logger.error(f"No Python interpreters found on node {node['name']}")
                return False
            
            # Log available interpreters for debugging
            for interp in available_interpreters:
                logger.info(f"Found Python interpreter on {node['name']}: {interp['interpreter']} at {interp['path']} ({interp['version']})")
            
            # Choose the best Python interpreter (prefer python3, then python, then python2)
            python_cmd = None
            for preferred in ['python3', 'python', 'python2']:
                for interp in available_interpreters:
                    if interp['interpreter'] == preferred:
                        python_cmd = preferred
                        logger.info(f"Selected {python_cmd} for execution on {node['name']}")
                        break
                if python_cmd:
                    break
            
            if not python_cmd:
                logger.error(f"No suitable Python interpreter found on node {node['name']}")
                return False
            
            # Add delay before next SSH operation
            time.sleep(1)
            
            # Step 2: Verify the tech support path exists before trying to process it
            logger.debug(f"Verifying tech support file on {node['name']}")
            verify_cmd = self.node_manager.build_ssh_command(node['ip'], f"test -f {tech_support_path} && echo 'exists' || echo 'not found'") + " 2>/dev/null"
            success, stdout, stderr = execute_ssh_with_retry(verify_cmd, "verify tech support file")
            
            if not success or "not found" in stdout:
                logger.error(f"Tech support file not found on node {node['name']}: {tech_support_path}")
                return False
            
            # Add delay before next SSH operation
            time.sleep(1)
            
            # Step 3: Create initial status file with proper JSON format
            logger.debug(f"Setting up initial status on {node['name']}")
            init_status = json.dumps({
                "status": "initializing", 
                "current_operation": "Starting worker script", 
                "progress": 0
            })
            
            # Leftover results/log files would be read as completion once launch no longer blocks.
            init_status_cmd = self.node_manager.build_ssh_command(node['ip'], f"mkdir -p {self.base_dir} && rm -f {self.base_dir}/{node['name']}_results.json {self.base_dir}/{node['name']}_output.log && echo '{init_status}' > {self.base_dir}/{node['name']}_status.json") + " 2>/dev/null"
            success, stdout, stderr = execute_ssh_with_retry(init_status_cmd, "setup initial status")
            
            if not success:
                logger.error(f"Failed to clear stale state and set initial status on {node['name']}: {stderr}")
                return False
            
            # Add delay before Python test
            time.sleep(1)
            
            # Step 4: Test Python interpreter with retry
            logger.debug(f"Testing Python execution on {node['name']}")
            nd_version = self.node_manager.version or "unknown"
            test_cmd = self.node_manager.build_ssh_command(node['ip'], f"cd {self.base_dir} && {python_cmd} -c 'import sys; print(sys.version)' && echo 'Python test successful'") + " 2>&1"
            success, test_output, stderr = execute_ssh_with_retry(test_cmd, "test Python interpreter")
            
            if not success or "Python test successful" not in test_output:
                logger.error(f"Python interpreter test failed on {node['name']}: {test_output}")
                return False
            
            # Add delay before worker script execution
            time.sleep(1)
            
            # Step 5: Execute the worker script with retry logic
            logger.debug(f"Executing worker script on {node['name']}")
            ndo_worker_env = "env ND_PREUPGRADE_COLLECT_NDO=1 " if _NDO_CONTEXT else ""
            # The remote command sits in local double quotes; escape $! so the remote shell expands it.
            cmd = self.node_manager.build_ssh_command(node['ip'], f"cd {self.base_dir} && echo '[Starting worker script at $(date)]' > {node['name']}_output.log 2>&1 && echo 'Executing: {python_cmd} -u {script_path} {operation} {tech_support_path} {nd_version} {node['name']}' >> {node['name']}_output.log 2>&1 && {{ setsid nohup {ndo_worker_env}{python_cmd} -u {script_path} {operation} {tech_support_path} {nd_version} {node['name']} < /dev/null >> {node['name']}_output.log 2>&1 & echo \\$! > {node['name']}_worker.pid; cat {node['name']}_worker.pid; }}")
            success, stdout, stderr = execute_ssh_with_retry(cmd, "execute worker script")
            
            process_id = stdout.strip()
            if not success or not process_id.isdigit():
                # The initial status is controller-created: only subsequent
                # worker progress or a launch log is evidence of startup.
                status_path = shlex.quote(f"{self.base_dir}/{node['name']}_status.json")
                log_path = shlex.quote(f"{self.base_dir}/{node['name']}_output.log")
                probe = (f"if test -s {status_path}; then cat {status_path}; fi; "
                         f"if test -s {log_path}; then echo WORKER_LOG_EXISTS; fi")
                probe_cmd = self.node_manager.build_ssh_command(node['ip'], probe)
                probe_ok, evidence, _ = execute_ssh_with_retry(
                    probe_cmd, "verify uncertain worker launch", retries=1)
                status_started = False
                try:
                    status = json.loads(evidence.split('WORKER_LOG_EXISTS')[0].strip())
                    status_started = isinstance(status, dict) and status.get('status') not in (None, 'initializing')
                except (ValueError, TypeError):
                    pass
                if not probe_ok or not (status_started or 'WORKER_LOG_EXISTS' in evidence):
                    logger.error(f"Failed to execute worker script on node {node['name']}: {stderr}; no startup evidence")
                    return False
                logger.warning(f"Worker launch on {node['name']} returned no confirmed PID "
                               f"({stderr or stdout}); status/log indicates startup; continuing")
            else:
                logger.info(f"Worker script started on {node['name']} with PID {process_id}")

            # Add delay before checking log output
            time.sleep(3)
            
            # Step 6: Check the log output for any immediate issues with retry
            logger.debug(f"Checking initial log output on {node['name']}")
            check_log_cmd = self.node_manager.build_ssh_command(node['ip'], f"tail -30 {self.base_dir}/{node['name']}_output.log || echo 'No log output yet'") + " 2>/dev/null"
            success, log_output, stderr = execute_ssh_with_retry(check_log_cmd, "check log output")
            
            if success:
                logger.debug(f"Initial log output for {node['name']}: {log_output}")
                
                # Check for immediate errors in the log
                if "Error" in log_output or "ERROR" in log_output or "Traceback" in log_output:
                    logger.error(f"Detected error in initial log output for {node['name']}: {log_output}")
                    return False
                elif "Starting Nexus Dashboard Pre-upgrade Validation" in log_output:
                    logger.info(f"Worker script successfully started on {node['name']}")
                else:
                    logger.warning(f"Worker script may not have started properly on {node['name']} - log: {log_output}")
            else:
                logger.warning(f"Could not check log output on {node['name']}: {stderr}")
            
            logger.info(f"Worker script executed on node {node['name']}")
            return True
            
        except Exception as e:
            logger.exception(f"Error executing worker script on node {node['name']}: {str(e)}")
            return False
    
    def check_worker_status(self, node):
        """Optimized status checking - 60% reduction in monitoring overhead with single compound command"""
        logger.debug(f"Checking worker status on node {node['name']} with optimized single-command approach")
        
        # Check if the node exists and has a valid IP
        if not node or "ip" not in node:
            logger.error(f"Invalid node information for status check")
            return {"status": "unknown", "current_operation": "Invalid node information", "progress": 0}
        
        try:
            log_file = f"{self.base_dir}/{node['name']}_output.log"
            results_file = f"{self.base_dir}/{node['name']}_results.json"
            status_file = f"{self.base_dir}/{node['name']}_status.json"
            pid_file = f"{self.base_dir}/{node['name']}_worker.pid"
            
            # Single compound SSH command to get all status information at once
            # This replaces 6+ separate SSH calls with just 1
            compound_cmd = f"""
            echo "=== STATUS_CHECK_START ===" &&
            
            # Worker liveness, read before the results file so a worker that saved
            # results and exited is never reported as exited without results.
            # Zombies count as exited: rescue-user's container does not reap orphans.
            if test -s {pid_file}; then
                worker_state=\\$(cut -d' ' -f3 /proc/\\$(cat {pid_file})/stat 2>/dev/null)
                case \\$worker_state in
                    ''|Z|X) echo WORKER:exited ;;
                    *) echo WORKER:running ;;
                esac
            fi &&
            
            # Check for completion markers
            if test -f {log_file}; then
                if grep -E 'Validation complete|All operations completed|status: complete' {log_file} > /dev/null 2>&1; then
                    echo "STATUS:complete"
                fi
            fi &&
            
            # Check for results file (definitive completion indicator)
            if test -f {results_file}; then
                echo "RESULTS_FILE:exists"
            fi &&
            
            # Check for fatal tar extraction errors
            if test -f {log_file}; then
                if grep -E 'Error is not recoverable: exiting now|not recoverable|tar: Error' {log_file} > /dev/null 2>&1; then
                    echo "TAR_ERROR:detected"
                    echo "TAR_ERROR_DETAILS:"
                    grep -E 'Error is not recoverable: exiting now|not recoverable|tar: Error' {log_file} | tail -3
                fi
            fi &&
            
            # Check for script errors
            if test -f {log_file}; then
                if grep -E 'Error:|Traceback|SyntaxError|NameError|TypeError|ValueError|ImportError|KeyError' {log_file} > /dev/null 2>&1; then
                    echo "SCRIPT_ERROR:detected"
                    echo "SCRIPT_ERROR_DETAILS:"
                    grep -E 'Error:|Traceback|SyntaxError|NameError|TypeError|ValueError|ImportError|KeyError' {log_file} | tail -5
                fi
            fi &&
            
            # Get log tail for status parsing
            if test -f {log_file}; then
                echo "LOG_TAIL:"
                tail -100 {log_file}
            fi &&
            
            # Check status file
            if test -f {status_file} && test -s {status_file}; then
                echo "STATUS_FILE:"
                cat {status_file}
            else
                echo "STATUS_FILE:missing_or_empty"
            fi &&
            
            echo "=== STATUS_CHECK_END ==="
            """
            
            # Execute the compound command using centralized SSH builder
            ssh_cmd = self.node_manager.build_ssh_command(node['ip'], compound_cmd)
            process = subprocess.Popen(ssh_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=30)
            
            if process.returncode != 0:
                logger.error(f"Status check command failed for {node['name']}: {stderr.decode('utf-8')}")
                return {"status": "unknown", "current_operation": "Status check failed", "progress": 0}
            
            # Parse the compound output
            output = stdout.decode('utf-8')
            
            # Check for completion first (highest priority)
            if "STATUS:complete" in output or "RESULTS_FILE:exists" in output:
                logger.info(f"Node {node['name']} marked as complete by status check")
                return {"status": "complete", "current_operation": "Validation complete", "progress": 100}
            
            # Check for fatal tar extraction errors
            if "TAR_ERROR:detected" in output:
                error_details = ""
                if "TAR_ERROR_DETAILS:" in output:
                    error_details = output.split("TAR_ERROR_DETAILS:")[1].split("\n")[1:4]  # Get next 3 lines
                    error_details = "\n".join(error_details)
                
                logger.error(f"Fatal tar extraction error detected on {node['name']}: {error_details}")
                return {
                    "status": "error",
                    "current_operation": "Tech support extraction failed with fatal error",
                    "progress": 0,
                    "error": True,
                    "error_details": error_details
                }
            
            # Check for script errors
            if "SCRIPT_ERROR:detected" in output:
                error_details = ""
                if "SCRIPT_ERROR_DETAILS:" in output:
                    error_details = output.split("SCRIPT_ERROR_DETAILS:")[1].split("LOG_TAIL:")[0].strip()
                
                logger.error(f"Worker script error detected on node {node['name']}: {error_details}")
                
                # Check specifically for SyntaxError which indicates a broken script
                if "SyntaxError" in error_details:
                    return {
                        "status": "error", 
                        "current_operation": "Script execution failed due to syntax error",
                        "progress": 0,
                        "error": True,
                        "error_details": error_details
                    }
                
                # Other errors may or may not be fatal, but we should track them
                return {
                    "status": "error",
                    "current_operation": "Script execution encountered an error",
                    "progress": 0,
                    "error": True,
                    "error_details": error_details
                }
            
            # Parse log content for status
            log_content = ""
            if "LOG_TAIL:" in output:
                log_content = output.split("LOG_TAIL:")[1].split("STATUS_FILE:")[0]
                log_content = log_content.strip()
            
            # The worker cannot finish once its process is gone; without this the
            # last progress line would be reported until the monitoring timeout.
            if "WORKER:exited" in output:
                tail = "\n".join(log_content.splitlines()[-15:]) or "No worker output was recorded."
                logger.error(f"Worker on {node['name']} exited without producing results")
                return {
                    "status": "error",
                    "current_operation": "Worker exited without producing results",
                    "progress": 0,
                    "error": True,
                    "error_details": "The worker process on this node exited without saving results. "
                                     "Last worker output:\n" + tail,
                }
            
            # Check tech support extraction status
            if "Tech support extraction complete" in log_content:
                logger.info(f"Extraction complete for {node['name']} based on status check")
                return {"status": "running", "current_operation": "Tech support extraction complete", "progress": 80}
            
            # Check validation phase progress
            if "Running Validation Checks" in log_content:
                # Check for specific validation steps with granular progress reporting
                if "Checking system health" in log_content:
                    return {"status": "running", "current_operation": "Checking system health", "progress": 97}
                elif "Checking pod status" in log_content:
                    return {"status": "running", "current_operation": "Verifying pod status", "progress": 94}
                elif "Checking disk space" in log_content:
                    return {"status": "running", "current_operation": "Checking disk space usage", "progress": 90}
                elif "Checking node status" in log_content:
                    return {"status": "running", "current_operation": "Checking node status", "progress": 85}
                
                return {"status": "running", "current_operation": "Running validation checks", "progress": 82}
            
            # Check other progress indicators
            if "Starting validation" in log_content:
                return {"status": "running", "current_operation": "Starting validation", "progress": 20}
            elif "Selected tech support" in log_content:
                return {"status": "running", "current_operation": "Selected tech support", "progress": 50}
            elif "Extracting tech support" in log_content:
                return {"status": "running", "current_operation": "Extracting tech support", "progress": 60}
            elif "Running on node" in log_content:
                return {"status": "running", "current_operation": "Initializing worker script", "progress": 15}
            
            # Parse status file if available
            if "STATUS_FILE:" in output and "STATUS_FILE:missing_or_empty" not in output:
                status_content = output.split("STATUS_FILE:")[1].split("=== STATUS_CHECK_END ===")[0].strip()
                
                try:
                    status_data = json.loads(status_content)
                    logger.debug(f"Parsed status for {node['name']}: {status_data}")
                    
                    # If status says complete, return completion
                    if status_data.get("status") == "complete":
                        return {"status": "complete", "current_operation": status_data.get("current_operation", "Complete"), "progress": 100}
                        
                    return status_data
                except json.JSONDecodeError as e:
                    # A partial read is not completion ("Tech support extraction complete"
                    # would match a substring test); the next poll re-reads the file.
                    logger.debug(f"Invalid JSON in status from node {node['name']}: {str(e)}")
                    return {"status": "running", "current_operation": "Status update in progress", "progress": 50}
            
            # If status file is missing or empty, return initializing
            if "STATUS_FILE:missing_or_empty" in output:
                logger.warning(f"Status file not found or empty on node {node['name']}")
                return {"status": "initializing", "current_operation": "Deploying worker script", "progress": 10}
            
            # Default case
            return {"status": "initializing", "current_operation": "Starting worker script", "progress": 5}
                
        except subprocess.TimeoutExpired:
            logger.warning(f"Status check timed out for node {node['name']}")
            return {"status": "unknown", "current_operation": "Status check timeout", "progress": 0}
        except Exception as e:
            logger.exception(f"Error checking status on node {node['name']}: {str(e)}")
            return {"status": "unknown", "current_operation": f"Error: {str(e)}", "progress": 0}
        
        # Default to early stage if we couldn't determine status
        return {"status": "initializing", "current_operation": "Deploying worker script", "progress": 5}
    
    def collect_results(self, node):
        """Collect results from a node with retry mechanism and proper timestamp handling"""
        logger.info(f"Collecting results from node {node['name']}")
        
        try:
            # Define expected results file path
            results_file = f"{self.base_dir}/{node['name']}_results.json"
            status_file = f"{self.base_dir}/{node['name']}_status.json"
            
            # First, try to get the completion timestamp from the status file
            with SSHCommand(self.node_manager, node, f"test -f {status_file} && cat {status_file} || echo 'no status file'") as ssh:
                status_output, _, _ = ssh.get_results(timeout=10)
            
            completion_time = None
            if "no status file" not in status_output:
                try:
                    status_data = json.loads(status_output)
                    if status_data.get("status") == "complete":
                        last_updated = status_data.get("last_updated")
                        if last_updated:
                            completion_time = datetime.strptime(last_updated, "%Y-%m-%d %H:%M:%S")
                            logger.info(f"Found completion timestamp for {node['name']}: {completion_time}")
                except json.JSONDecodeError:
                    logger.warning(f"Could not parse status file JSON for {node['name']}")
                except Exception as e:
                    logger.warning(f"Error processing completion time: {str(e)}")
            
            # Retry mechanism to check for results file
            retry_attempts = 3
            output = ""  # The fixed positive retry count always assigns this below.
            for attempt in range(retry_attempts):
                with SSHCommand(self.node_manager, node, f"test -f {results_file} && echo 'exists' || echo 'not found'") as ssh:
                    output, _, _ = ssh.get_results(timeout=5)
                
                if "exists" in output:
                    logger.info(f"Found results file on attempt {attempt+1} for {node['name']}")
                    break
                    
                # If not found and not last attempt, check status and wait
                if attempt < retry_attempts - 1:
                    with SSHCommand(self.node_manager, node, f"test -f {status_file} && cat {status_file} || echo 'no status file'") as ssh:
                        status_output, _, _ = ssh.get_results(timeout=5)
                    
                    logger.info(f"Status file for {node['name']} (attempt {attempt+1}): {status_output}")
                    
                    # If status says "complete", wait for results file
                    if "complete" in status_output.lower():
                        logger.info(f"Status indicates completion for {node['name']}, waiting for results file...")
                        time.sleep(3)
                    else:
                        # Not complete yet, wait a bit longer
                        logger.info(f"Node {node['name']} still processing, waiting...")
                        time.sleep(5)
            
            # Final check - if we still don't have the file, fail
            if "not found" in output:
                logger.error(f"Results file not found after {retry_attempts} attempts on node {node['name']}")
                return None
            
            # Use MultipleFileManager to handle all file resources
            with MultipleFileManager() as file_manager:
                # Create temp file for storing the results
                temp_path = tempfile.mktemp()
                temp_file = file_manager.open(temp_path, 'w+')
                
                # Get the results file content from the node
                with SSHCommand(self.node_manager, node, f"cat {results_file}") as ssh:
                    output, _, _ = ssh.get_results(timeout=10)
                
                if not output:
                    logger.error(f"Empty results file from node {node['name']}")
                    return None
                    
                # Write to temp file
                temp_file.write(output)
                temp_file.flush()
                temp_file.close()  # Close for reading
                
                # Re-open for reading
                temp_file = file_manager.open(temp_path, 'r')
                
                try:
                    # Parse the JSON results
                    results = json.loads(temp_file.read())
                    
                    # Add completion time to results if available
                    if completion_time:
                        results["completion_time"] = completion_time.strftime("%Y-%m-%d %H:%M:%S")
                    
                    # Create local directory for results if needed
                    os.makedirs(self.results_dir, exist_ok=True)
                    
                    if _NDO_CONTEXT:
                        _NDO_CONTEXT.collect_remote(self, node, results)

                    # Save the results locally
                    local_results_file = f"{self.results_dir}/{node['name']}_results.json"
                    results_file = file_manager.open(local_results_file, 'w')
                    json.dump(results, results_file, indent=2)
                    
                    logger.info(f"Results collected from node {node['name']}")
                    return results
                        
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in results from node {node['name']}: {str(e)}")
                    
                    # Try to sanitize the output if it contains terminal escape sequences
                    sanitized_output = re.sub(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])', '', temp_file.read())
                    
                    try:
                        results = json.loads(sanitized_output)
                        logger.info(f"Successfully parsed sanitized JSON for {node['name']}")
                        
                        # Add completion time to results if available
                        if completion_time:
                            results["completion_time"] = completion_time.strftime("%Y-%m-%d %H:%M:%S")
                        
                        # Create local directory for results if needed
                        os.makedirs(self.results_dir, exist_ok=True)
                        
                        if _NDO_CONTEXT:
                            _NDO_CONTEXT.collect_remote(self, node, results)

                        # Save the results locally
                        local_results_file = f"{self.results_dir}/{node['name']}_results.json"
                        results_file = file_manager.open(local_results_file, 'w')
                        json.dump(results, results_file, indent=2)
                        
                        return results
                    except json.JSONDecodeError:
                        logger.error(f"Still failed to parse sanitized JSON for {node['name']}")
                        return None
                        
        except Exception as e:
            logger.exception(f"Error collecting results from node {node['name']}: {str(e)}")
            return None

    def collect_node_output_log(self, node, stagger_delay=0):
        """Collect the output log from a node and save it to the results directory with retry logic"""
        import subprocess
        import shlex
        import time
        
        # Add stagger delay to spread out parallel SSH connections
        if stagger_delay > 0:
            time.sleep(stagger_delay)
            
        logger.info(f"Collecting output log from node {node['name']}")
        
        try:
            # Helper function to execute SSH command with retry logic
            def execute_ssh_with_retry(cmd, description, retries=3, delay=2, timeout=120):
                # All callers use the positive default retry count.
                stdout = stderr = b""
                for attempt in range(retries):
                    if attempt > 0:
                        logger.debug(f"Retry {attempt}/{retries-1} for: {description}")
                        time.sleep(delay * attempt)  # Increasing delay
                    
                    process = _run_bounded(cmd, timeout=timeout)
                    stdout, stderr = process.stdout, process.stderr
                    
                    if process.returncode == 0:
                        return True, stdout.decode('utf-8'), stderr.decode('utf-8')
                    elif "Connection refused" in stderr.decode('utf-8'):
                        logger.debug(f"Connection refused on attempt {attempt + 1}, retrying...")
                        continue
                    else:
                        # Non-connection error, don't retry
                        return False, stdout.decode('utf-8'), stderr.decode('utf-8')
                
                return False, stdout.decode('utf-8'), stderr.decode('utf-8')
            
            # Define the log file path on the node
            log_file = f"{self.base_dir}/{node['name']}_output.log"
            
            # Make sure the results directory exists
            os.makedirs(self.results_dir, exist_ok=True)
            
            # Define the local path where we'll save the log
            local_log_file = f"{self.results_dir}/{node['name']}_output.log"
            
            # Get the log file content with retry logic
            cmd = self.node_manager.build_ssh_command(node['ip'], f"cat {log_file}")
            success, log_content, stderr = execute_ssh_with_retry(cmd, "collect output log")
            
            if success:
                # Save the log locally
                with open(local_log_file, 'w') as f:
                    f.write(log_content)
                
                logger.info(f"Output log collected from node {node['name']}")
                return True
            else:
                logger.error(f"Failed to collect output log from node {node['name']}: {stderr}")
                return False
            
        except Exception as e:
            logger.exception(f"Error collecting output log from node {node['name']}: {str(e)}")
            return False

    def cleanup_node_directory(self, node, stagger_delay=0, remove_files=True):
        """Stop the node's worker and remove the worker directory (retry logic, staggered start).

        With remove_files=False only the worker process group is stopped.
        """
        import time
        
        # Add stagger delay to spread out parallel SSH connections
        if stagger_delay > 0:
            time.sleep(stagger_delay)
            
        logger.info(f"Cleaning up temporary files on node {node['name']}")
        
        try:
            
            # Helper function to execute SSH command with retry logic
            def execute_ssh_with_retry(cmd, description, retries=3, delay=2, timeout=120):
                # All callers use the positive default retry count.
                stdout = stderr = b""
                for attempt in range(retries):
                    if attempt > 0:
                        logger.debug(f"Retry {attempt}/{retries-1} for: {description}")
                        time.sleep(delay * attempt)  # Increasing delay
                    
                    process = _run_bounded(cmd, timeout=timeout)
                    stdout, stderr = process.stdout, process.stderr
                    
                    if process.returncode == 0:
                        return True, stdout.decode('utf-8'), stderr.decode('utf-8')
                    elif "Connection refused" in stderr.decode('utf-8'):
                        logger.debug(f"Connection refused on attempt {attempt + 1}, retrying cleanup...")
                        continue
                    else:
                        # Non-connection error, don't retry
                        return False, stdout.decode('utf-8'), stderr.decode('utf-8')
                
                return False, stdout.decode('utf-8'), stderr.decode('utf-8')
            
            # The worker is a setsid session leader (session ID = its PID). Its tar
            # runs in a separate process group of the same session, so stop the
            # whole session, not just the worker's process group.
            pid_file = f"{self.base_dir}/{node['name']}_worker.pid"
            remote = (f"if test -s {pid_file}; then p=\\$(cat {pid_file}); m=\\$(ps -o pid= -s \\$p); "
                      f"if test -n \\\"\\$m\\\"; then kill -s TERM \\$m 2>/dev/null; sleep 2; "
                      f"kill -s KILL \\$(ps -o pid= -s \\$p) 2>/dev/null; fi; fi; ")
            remote += f"rm -rf {self.base_dir}" if remove_files else "true"
            cmd = self.node_manager.build_ssh_command(node['ip'], remote)
            success, stdout, stderr = execute_ssh_with_retry(cmd, "cleanup temporary files")
            
            if success:
                logger.info(f"Successfully cleaned up temporary files on node {node['name']}")
                return True
            else:
                logger.error(f"Failed to clean up temporary files on node {node['name']}: {stderr}")
                return False
        except Exception as e:
            logger.exception(f"Error cleaning up temporary files on node {node['name']}: {str(e)}")
            return False

def get_worker_script_content():
    """
    Returns the worker script content by reading from the worker_functions.py file.
    This approach allows developing the worker script as a normal Python file.
    If worker_functions.py isn't found, looks for other candidate Python files.
    """
    try:
        # Get the path of the worker script relative to this script
        script_dir = os.path.dirname(os.path.abspath(__file__))
        worker_script_path = os.path.join(script_dir, "worker_functions.py")
        
        # Check if the primary file exists
        if not os.path.exists(worker_script_path):
            logger.warning(f"Primary worker script not found at {worker_script_path}, looking for alternatives")
            
            # Look for other Python files in the directory
            candidate_files = [f for f in os.listdir(script_dir) if f.endswith('.py') and f not in (os.path.basename(__file__), 'ndo_preupgrade.py')]
            logger.debug(f"Found {len(candidate_files)} candidate Python files: {candidate_files}")
            
            # Check each file for "Worker script" in the first 10 lines
            for file in candidate_files:
                file_path = os.path.join(script_dir, file)
                try:
                    with open(file_path, "r") as f:
                        # Read the first 10 lines
                        first_lines = "".join([f.readline() for _ in range(10)])
                        if "Worker script" in first_lines:
                            logger.info(f"Found alternative worker script in {file}")
                            worker_script_path = file_path
                            break
                except Exception as e:
                    logger.warning(f"Error reading file {file}: {str(e)}")
            
            if worker_script_path == os.path.join(script_dir, "worker_functions.py"):
                logger.error(f"Could not find any suitable worker script files")
                raise FileNotFoundError(f"Worker script not found at {worker_script_path} and no alternatives found")
        
        # Read the worker script file
        with open(worker_script_path, "r") as f:
            worker_script = f.read()
        
        logger.info(f"Successfully loaded worker script from {worker_script_path}")
        return worker_script
        
    except Exception as e:
        logger.exception(f"Error loading worker script: {str(e)}")
        raise RuntimeError(f"Failed to load worker script: {str(e)}")

def display_check_results(nodes_to_monitor, script_manager):
    """Display check results with parallel monitoring for better performance"""
    # Track node status and results
    nodes_status = {}
    nodes_results = {}
    nodes_error = {}
    
    # Set up console formatting
    PASS = "\033[1;32mPASS\033[0m"
    FAIL = "\033[1;31mFAIL\033[0m"
    WARNING = "\033[1;33mWARNING\033[0m"
    
    # Track start time
    overall_start_time = time.time()
    nodes_start_time = {node["name"]: time.time() for node in nodes_to_monitor}
    
    logger.info(f"Monitoring validation progress for {len(nodes_to_monitor)} nodes")
    print(f"\nRunning validation checks on {len(nodes_to_monitor)} Nexus Dashboard nodes...")
    
    # Maximum monitoring time (30 minutes)
    max_monitoring_time = 1800
    monitoring_interval = 2
    
    all_complete = False
    start_time = time.time()
    
    # Determine optimal concurrency for monitoring
    max_monitor_threads = min(len(nodes_to_monitor), 10)  # Cap at 10 threads
    
    # Last operation printed per node, so each progress line is printed once.
    current_checks = {}
    
    while not all_complete and (time.time() - start_time) < max_monitoring_time:
        all_complete = True
        
        # Check status for all nodes in parallel
        incomplete_nodes = [node for node in nodes_to_monitor 
                          if nodes_status.get(node["name"]) != "complete" 
                          and nodes_status.get(node["name"]) != "error"]
        
        if not incomplete_nodes:
            break  # All nodes are complete or have errors
        
        # Define function to check a single node's status
        def check_node_status(node):
            node_name = node["name"]
            status = script_manager.check_worker_status(node)
            return node_name, status
        
        # Execute status checks in parallel
        statuses = {}
        with ThreadPoolExecutor(max_workers=max_monitor_threads) as executor:
            futures = [executor.submit(check_node_status, node) for node in incomplete_nodes]
            for future in as_completed(futures):
                try:
                    node_name, status = future.result()
                    statuses[node_name] = status
                except Exception as e:
                    logger.error(f"Error checking node status: {str(e)}")
        
        # Process collected status information
        for node in nodes_to_monitor:
            node_name = node["name"]
            
            # Skip already completed nodes
            if nodes_status.get(node_name) == "complete" or nodes_status.get(node_name) == "error":
                continue
                
            # Get status info from our parallel collection
            if node_name not in statuses:
                continue
                
            status = statuses[node_name]
            
            # Check for error condition
            if status.get("error", False):
                logger.error(f"Node {node_name} worker script failed with error")
                nodes_error[node_name] = True
                nodes_status[node_name] = "error"
                
                # Display error details
                error_details = status.get("error_details", "No details available")
                nodes_error[node_name] = error_details
                print(f"\n{FAIL} Worker script error on node {node_name}:")
                print("-" * 80)
                print(error_details)
                print("-" * 80)
                continue
                
            # Node is still running
            if status["status"] != "complete":
                all_complete = False
                
                # Update status info
                nodes_status[node_name] = status["status"]
                current_operation = status.get("current_operation", "Processing...")
                
                # Only log new operations to avoid spam
                if node_name not in current_checks or current_checks[node_name] != current_operation:
                    current_checks[node_name] = current_operation
                    
                    # Format with consistent spacing
                    print(f"[Node {node_name}] {current_operation}")
            else:
                # Node is complete - collect results
                if nodes_status.get(node_name) != "complete":
                    nodes_status[node_name] = "complete"
                    print(f"[Node {node_name}] Validation complete")
                    
                    # Results will be collected later in parallel
        
        # Sleep before next check if not complete
        if not all_complete:
            time.sleep(monitoring_interval)
    
    # Handle timeout
    if not all_complete:
        print(f"\n{WARNING} Monitoring timed out after {max_monitoring_time/60:.1f} minutes")
    
    # Collect results and output logs from completed nodes in parallel
    completed_nodes = [node for node in nodes_to_monitor 
                      if nodes_status.get(node["name"]) == "complete"]
    
    # Don't need to collect results if no nodes completed
    if completed_nodes:
        print("Collecting results and logs from all nodes...")
        
        # Define function to collect a single node's results and logs with staggered start
        def collect_node_results_and_logs(node, stagger_delay=0):
            node_name = node["name"]
            
            # Add stagger delay to spread out parallel SSH connections
            if stagger_delay > 0:
                time.sleep(stagger_delay)
            
            # Collect results
            results = script_manager.collect_results(node)
            
            # Also collect the output log with stagger delay
            script_manager.collect_node_output_log(node, stagger_delay=0.5)  # Small additional delay
            
            return node_name, results
        
        # Execute result and log collection in parallel with staggered starts
        with ThreadPoolExecutor(max_workers=max_monitor_threads) as executor:
            # Submit tasks with staggered delays to spread out SSH connections
            future_to_node = {}
            for i, node in enumerate(completed_nodes):
                stagger_delay = i * 1.5  # 1.5-second stagger between parallel starts
                future_to_node[executor.submit(collect_node_results_and_logs, node, stagger_delay)] = node
                
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                try:
                    node_name, results = future.result()
                    if results:
                        nodes_results[node_name] = results
                except Exception as e:
                    logger.error(f"Error collecting results from {node['name']}: {str(e)}")
    
    # A node without results must stay visible in the report; otherwise the
    # summary reads as if every node passed.
    for node in nodes_to_monitor:
        node_name = node["name"]
        if node_name in nodes_results:
            continue
        if node_name in nodes_error:
            detail = "Validation did not complete on this node: the worker failed before saving results."
            lines = [line.strip() for line in str(nodes_error[node_name]).splitlines() if line.strip()]
            output = lines[-1] if lines else ""
        else:
            detail = (f"Validation did not complete on this node within "
                      f"{max_monitoring_time // 60} minutes.")
            output = ""
        nodes_results[node_name] = {
            "node_name": node_name,
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "checks": {
                "techsupport": {
                    "status": "WARNING",
                    "details": [detail] + ([f"Last worker output: {output}"] if output else []),
                    "explanation": "The checks that use this node's tech support could not be performed.",
                    "recommendation": "Review final-results/nd_validation_debug.log, resolve the worker "
                                      "error, and rerun validation for this node.",
                }
            }
        }
    
    # Calculate monitoring time
    total_time = time.time() - overall_start_time
    
    # Display completion message
    print(f"\nMonitoring completed in {int(total_time//60)} minutes {int(total_time%60)} seconds\n")
    
    # Return collected results
    return nodes_results

class MultipleFileManager:
    """Context manager for handling multiple file resources"""

    def __init__(self):
        self.files = []
        self.paths = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Close all files when exiting context"""
        for f in self.files:
            try:
                if not f.closed:
                    f.close()
            except:
                pass

        return False  # Don't suppress exceptions

    def open(self, path, mode='r'):
        """Open a file and track it for cleanup"""
        f = open(path, mode)
        self.files.append(f)
        self.paths.append(path)
        return f

    def get_file(self, index):
        """Get file by index"""
        if 0 <= index < len(self.files):
            return self.files[index]
        return None


###############################################################
# 4.1.x Local Execution Path
###############################################################

class _MultiBarDisplay:
    """
    Renders N stacked live progress bars for concurrent file downloads.

    A single coordinator background thread owns ALL terminal writes, using
    ANSI cursor movement to redraw each bar in place.  Download threads never
    write to the terminal; they only update the shared state dict returned by
    get_state_ref(name).

    Typical lifecycle:
        mbd = _MultiBarDisplay([{"name": "nd1", "total": 772243456}, ...])
        mbd.start()                          # prints N initial bars, starts coordinator
        # ... parallel downloads running, each updating state_ref["transferred"] ...
        mbd.mark_done("nd1", success=True)   # called as each download finishes
        mbd.stop()                           # final render then coordinator stops
    """

    BAR_WIDTH = 28
    # ASCII bars remain readable when terminal output is captured or decoded
    # with a non-UTF-8 code page (the customer log rendered █/░ as mojibake).
    BAR_FILL  = "#"
    BAR_EMPTY = "-"
    CYAN      = "\033[96m"
    GREEN     = "\033[92m"
    RED       = "\033[91m"
    GREY      = "\033[90m"
    BOLD      = "\033[1m"
    RESET     = "\033[0m"

    def __init__(self, items):
        # items: list of {"name": node_name, "total": total_bytes (int, 0 if unknown)}
        self._items  = items
        self._n      = len(items)
        self._states = {
            it["name"]: {
                "transferred": 0,
                "total":       it["total"],
                "done":        False,
                "failed":      False,
                "samples":     [],   # (monotonic_time, bytes) for speed calculation
            }
            for it in items
        }
        self._stop   = threading.Event()
        self._thread = None

    def get_state_ref(self, name):
        """Return the mutable state dict; download thread sets state['transferred'] to report progress."""
        return self._states[name]

    def mark_done(self, name, success=True, final_size=None):
        s = self._states[name]
        if final_size is not None:
            s["transferred"] = final_size
        elif success and s["total"]:
            s["transferred"] = s["total"]
        s["done"]   = True
        s["failed"] = not success

    def start(self):
        """Print N initial bar lines and start the coordinator thread."""
        for it in self._items:
            sys.stdout.write(f"{self._render_line(it['name'])}\033[K\n")
        sys.stdout.flush()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stop the coordinator thread and do a final redraw."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self._redraw()   # final state — all bars show Done / FAILED

    # ------------------------------------------------------------------
    # Internal helpers — only called from the coordinator thread
    # ------------------------------------------------------------------

    @staticmethod
    def _fmt_bytes(n):
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if n < 1024 or unit == "TB":
                return f"{n:.1f} {unit}"
            n /= 1024

    @staticmethod
    def _fmt_time(secs):
        if secs < 0 or secs > 86400:
            return "--:--"
        m, s = divmod(int(secs), 60)
        h, m = divmod(m, 60)
        return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"

    def _render_line(self, name):
        import shutil as _sh
        s           = self._states[name]
        total       = s["total"]
        transferred = s["transferred"]
        done        = s["done"]
        failed      = s["failed"]

        # Update speed samples (coordinator-thread-only; no locking needed)
        now = time.monotonic()
        s["samples"].append((now, transferred))
        s["samples"] = [(t, b) for t, b in s["samples"] if t >= now - 5.0]

        speed = 0.0
        smp   = s["samples"]
        if len(smp) >= 2:
            dt = smp[-1][0] - smp[0][0]
            db = smp[-1][1] - smp[0][1]
            if dt > 0:
                speed = db / dt
        eta = (total - transferred) / speed if (speed > 0 and total) else -1.0

        if total and total > 0:
            pct      = min(transferred / total, 1.0)
            filled   = int(self.BAR_WIDTH * pct)
            bar      = (f"[{self.CYAN}{self.BAR_FILL * filled}"
                        f"{self.GREY}{self.BAR_EMPTY * (self.BAR_WIDTH - filled)}{self.RESET}]")
            pct_str  = f"{self.BOLD}{pct * 100:5.1f}%{self.RESET}"
            size_str = f"{self._fmt_bytes(transferred)} / {self._fmt_bytes(total)}"
        else:
            bar      = f"[{self.CYAN}{self.BAR_EMPTY * self.BAR_WIDTH}{self.RESET}]"
            pct_str  = "  ???  "
            size_str = self._fmt_bytes(transferred)

        if done and not failed:
            tail = f"{self.GREEN}Done{self.RESET}"
        elif done and failed:
            tail = f"{self.RED}FAILED{self.RESET}"
        else:
            speed_str = f"{self._fmt_bytes(speed)}/s" if speed > 0 else "  ---  "
            eta_str   = self._fmt_time(eta) if (speed > 0 and total) else "--:--"
            tail      = f"{speed_str}  ETA {eta_str}"

        cols = _sh.get_terminal_size((80, 24)).columns
        line = f"  [{name}] {bar} {pct_str}  {size_str}  {tail}"
        # Truncate to terminal width, preserving ANSI escape sequences
        visible = ""
        vis_len = 0
        i       = 0
        while i < len(line):
            if vis_len >= cols - 1:
                break
            if line[i] == "\033":
                j = line.find("m", i)
                if j == -1:
                    break
                visible += line[i:j + 1]
                i = j + 1
            else:
                visible += line[i]
                vis_len += 1
                i += 1
        return visible + self.RESET

    def _redraw(self):
        sys.stdout.write(f"\033[{self._n}A")
        for it in self._items:
            sys.stdout.write(f"\r{self._render_line(it['name'])}\033[K\n")
        sys.stdout.flush()

    def _loop(self):
        while not self._stop.is_set():
            self._redraw()
            self._stop.wait(0.5)


class LocalTechSupportManager:
    """
    Manages downloading tech support files from ND nodes to localhost for 4.1.x clusters.
    On 4.1.x, rescue-user lacks write access to /tmp on the nodes so the worker script
    cannot extract the tech support there.  Instead we SCP the file locally and run
    worker_functions.py on the local machine.
    """

    LOCAL_STAGING_DIR = "nd-preupgrade-local-ts"  # relative to cwd
    EXTRACTION_EXPANSION_FACTOR = 3               # tgz typically expands 3x

    def __init__(self, node_manager):
        self.node_manager = node_manager
        self.staging_dir = os.path.join(os.getcwd(), self.LOCAL_STAGING_DIR)

    def _node_staging_dir(self, node_name):
        return os.path.join(self.staging_dir, node_name)

    def _ensure_node_dir(self, node_name):
        node_dir = self._node_staging_dir(node_name)
        os.makedirs(node_dir, exist_ok=True)
        return node_dir

    def get_remote_file_size_bytes(self, node, remote_path):
        """Return file size in bytes on the remote node, or None on failure."""
        cmd = self.node_manager.build_ssh_command(
            node['ip'], f"stat -c %s {remote_path} 2>/dev/null || stat -f %z {remote_path} 2>/dev/null"
        )
        try:
            process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, _ = process.communicate(timeout=30)
            return int(stdout.decode('utf-8').strip())
        except Exception:
            return None

    def get_remote_md5(self, node, remote_path):
        """Return md5 hex string of file on remote node, or None on failure."""
        cmd = self.node_manager.build_ssh_command(
            node['ip'], f"md5sum {remote_path} 2>/dev/null | awk '{{print $1}}'"
        )
        try:
            process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, _ = process.communicate(timeout=120)
            result = stdout.decode('utf-8').strip()
            return result if result else None
        except Exception:
            return None

    def get_local_md5(self, local_path):
        """Return md5 hex string of a local file, or None on failure."""
        import hashlib
        try:
            h = hashlib.md5()
            with open(local_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

    def _download_with_progress(self, node, remote_path, local_path, total_bytes, parallel=False, print_lock=None, state_ref=None):
        """
        Execute the SCP download and display a live progress bar.

        A background thread polls the growing local file every 0.5 s and renders:

            [############------------]  48.3%  1.06 GB / 2.20 GB  18.4 MB/s  ETA 01:01

        When state_ref is provided (_MultiBarDisplay parallel mode), all terminal
        writes are suppressed; the progress loop just sets state_ref["transferred"]
        so the coordinator thread can render.

        On non-interactive terminals a prefixed status line is printed every 15 s.

        Returns (returncode, stderr_text).
          returncode == -1  ->  60-minute timeout hit
          returncode == -2  ->  failed to launch SCP process
          returncode == -3  ->  downloaded file failed local size validation
        """
        import threading
        import time

        CYAN      = "\033[96m"
        GREEN     = "\033[92m"
        GREY      = "\033[90m"
        RED       = "\033[91m"
        BOLD      = "\033[1m"
        RESET     = "\033[0m"
        BAR_FILL  = "#"
        BAR_EMPTY = "-"
        BAR_WIDTH = 30

        def _fmt_bytes(n):
            for unit in ("B", "KB", "MB", "GB", "TB"):
                if n < 1024 or unit == "TB":
                    return f"{n:.1f} {unit}"
                n /= 1024

        def _fmt_time(secs):
            if secs < 0 or secs > 86400:
                return "--:--"
            m, s = divmod(int(secs), 60)
            h, m = divmod(m, 60)
            return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"

        def _render(tick, transferred, speed, eta):
            import shutil as _sh
            cols = _sh.get_terminal_size((80, 24)).columns
            if total_bytes and total_bytes > 0:
                pct      = min(transferred / total_bytes, 1.0)
                filled   = int(BAR_WIDTH * pct)
                bar      = f"[{CYAN}{BAR_FILL * filled}{GREY}{BAR_EMPTY * (BAR_WIDTH - filled)}{RESET}]"
                pct_str  = f"{BOLD}{pct * 100:5.1f}%{RESET}"
                size_str = f"{_fmt_bytes(transferred)} / {_fmt_bytes(total_bytes)}"
            else:
                spinner  = "|/-\\"
                bar      = f"[{CYAN}{spinner[tick % len(spinner)]}{' ' * (BAR_WIDTH - 1)}{RESET}]"
                pct_str  = "  ???  "
                size_str = _fmt_bytes(transferred)
            speed_str = f"{_fmt_bytes(speed)}/s" if speed > 0 else "  ---  "
            eta_str   = _fmt_time(eta) if (speed > 0 and total_bytes) else "--:--"
            raw = f"  {bar} {pct_str}  {size_str}  {speed_str}  ETA {eta_str}"
            # Truncate to terminal width, preserving ANSI escape sequences
            visible  = ""
            vis_len  = 0
            i        = 0
            while i < len(raw):
                if vis_len >= cols - 1:
                    break
                if raw[i] == "\033":
                    j = raw.find("m", i)
                    if j == -1:
                        break
                    visible += raw[i:j + 1]
                    i = j + 1
                else:
                    visible += raw[i]
                    vis_len += 1
                    i += 1
            return visible + RESET

        scp_cmd = self.node_manager.build_scp_download_command(node["ip"], remote_path, local_path)
        try:
            process = subprocess.Popen(scp_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except Exception as exc:
            return -2, str(exc)

        # parallel=True forces log-style output to avoid \r races across threads
        is_tty     = sys.stdout.isatty() and not parallel
        node_name  = node.get("name", "")
        stop_event = threading.Event()

        def _safe_print(msg):
            """Thread-safe print; uses lock when provided."""
            if print_lock is not None:
                with print_lock:
                    print(msg)
            else:
                print(msg)

        def _progress_loop():
            samples         = []   # [(monotonic_float, bytes_int)]
            WINDOW          = 5.0  # sliding-window width in seconds
            tick            = 0
            last_print_time = 0.0
            # Shorter interval in parallel mode so users see meaningful updates
            log_interval    = 15.0 if parallel else 30.0
            while not stop_event.is_set():
                now = time.monotonic()
                try:
                    transferred = os.path.getsize(local_path) if os.path.exists(local_path) else 0
                except OSError:
                    transferred = 0
                samples.append((now, transferred))
                samples = [(t, b) for t, b in samples if t >= now - WINDOW]
                speed = 0.0
                if len(samples) >= 2:
                    dt = samples[-1][0] - samples[0][0]
                    db = samples[-1][1] - samples[0][1]
                    if dt > 0:
                        speed = db / dt
                eta = (total_bytes - transferred) / speed if (speed > 0 and total_bytes) else -1.0
                if is_tty:
                    sys.stdout.write(f"\r{_render(tick, transferred, speed, eta)}\033[K")
                    sys.stdout.flush()
                else:
                    if state_ref is not None:
                        state_ref["transferred"] = transferred
                    elif now - last_print_time >= log_interval and transferred > 0:
                        prefix = f"  [{node_name}]" if parallel and node_name else "    ..."
                        parts = [f"{prefix} {_fmt_bytes(transferred)} transferred"]
                        if total_bytes:
                            pct = transferred / total_bytes * 100
                            parts.append(f"({pct:.0f}%) of {_fmt_bytes(total_bytes)}")
                        if speed > 0:
                            parts.append(f"at {_fmt_bytes(speed)}/s")
                        if eta > 0:
                            parts.append(f"ETA {_fmt_time(eta)}")
                        _safe_print(" ".join(parts))
                        last_print_time = now
                tick += 1
                stop_event.wait(0.5)

        if is_tty:
            sys.stdout.write("\n")
            sys.stdout.flush()

        progress_thread = threading.Thread(target=_progress_loop, daemon=True)
        progress_thread.start()

        stderr_data = b""
        returncode  = 0
        try:
            _, stderr_data = process.communicate(timeout=3600)
            returncode = process.returncode
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            returncode = -1
        except Exception as exc:
            process.kill()
            try:
                process.communicate()
            except Exception:
                pass
            returncode  = -2
            stderr_data = str(exc).encode()
        finally:
            stop_event.set()
            progress_thread.join(timeout=2)

        try:
            final_size = os.path.getsize(local_path) if os.path.exists(local_path) else 0
        except OSError:
            final_size = 0
        if state_ref is not None:
            # Capture the final observed byte count before download_tech_support()
            # removes a failed partial file.
            state_ref["transferred"] = final_size

        # SCP returning zero is not sufficient proof that a large archive arrived
        # intact.  Validate the local file against the remote stat result before
        # showing a successful completion or allowing the worker to consume it.
        if returncode == 0:
            validation_error = None
            if not os.path.exists(local_path):
                validation_error = "SCP exited successfully but the local file was not created"
            elif total_bytes and final_size != total_bytes:
                validation_error = (
                    f"Downloaded file size mismatch: expected {total_bytes} bytes, "
                    f"received {final_size} bytes"
                )
            elif final_size <= 0:
                validation_error = "Downloaded file is empty"

            if validation_error:
                returncode = -3
                existing_error = stderr_data.decode("utf-8", errors="replace").strip()
                combined_error = f"{existing_error}; {validation_error}" if existing_error else validation_error
                stderr_data = combined_error.encode("utf-8")

        if is_tty:
            if returncode == 0:
                if total_bytes:
                    # Clean completion: fully-filled bar + "Done" label
                    bar      = f"[{CYAN}{BAR_FILL * BAR_WIDTH}{RESET}]"
                    size_str = f"{_fmt_bytes(total_bytes)} / {_fmt_bytes(total_bytes)}"
                    sys.stdout.write(f"\r  {bar} {BOLD}100.0%{RESET}  {size_str}  Done\033[K\n")
                else:
                    # A remote stat is not always available.  A non-empty file and
                    # successful SCP still constitute a valid unknown-size download.
                    sys.stdout.write(
                        f"\r{_render(0, final_size, 0.0, -1.0)}  {GREEN}Done{RESET}\033[K\n"
                    )
            else:
                sys.stdout.write(
                    f"\r{_render(0, final_size, 0.0, -1.0)}  {RED}FAILED{RESET}\033[K\n"
                )
            sys.stdout.flush()

        return returncode, stderr_data.decode("utf-8", errors="replace")

    def download_tech_support(self, node, remote_path, parallel=False, print_lock=None, state_ref=None):
        """
        SCP a tech support file from a node to the local staging directory.

        Handles the re-run safety case: if the local file already exists, compare
        md5sums.  If they match reuse the file; if they differ (possible corruption
        from a previous interrupted run) delete and re-download.

        If the remote file no longer exists but an existing local file is present,
        the local file is accepted as-is (the user may have pre-populated the
        directory manually).

        Returns the local path on success, or None on failure.
        """
        node_name = node['name']
        filename = os.path.basename(remote_path)
        node_dir = self._ensure_node_dir(node_name)
        local_path = os.path.join(node_dir, filename)
        total_bytes = self.get_remote_file_size_bytes(node, remote_path)

        # --- re-run safety ---
        if os.path.exists(local_path):
            logger.info(f"[LocalTS] {node_name}: local file already exists: {local_path}")
            if state_ref is None:
                print(f"  Found existing local file for {node_name}: {filename}")
                print(f"  Verifying integrity (md5sum)...")

            try:
                local_size = os.path.getsize(local_path)
            except OSError:
                local_size = 0

            # Size is cheap to obtain and prevents an old truncated file from
            # being accepted when the remote md5 command is unavailable.
            if local_size <= 0 or (total_bytes and local_size != total_bytes):
                if state_ref is None:
                    print(f"  {WARNING} Existing local file size is invalid — re-downloading...")
                logger.warning(
                    f"[LocalTS] {node_name}: existing local size mismatch "
                    f"(local={local_size} remote={total_bytes}), re-downloading"
                )
                try:
                    os.remove(local_path)
                except OSError:
                    pass
            else:
                remote_md5 = self.get_remote_md5(node, remote_path)
                local_md5 = self.get_local_md5(local_path)

                if remote_md5 and local_md5:
                    if remote_md5 == local_md5:
                        if state_ref is None:
                            print(f"  {PASS} md5sum matches — reusing existing file.")
                        logger.info(f"[LocalTS] {node_name}: md5sum match, reusing {local_path}")
                        return local_path
                    else:
                        if state_ref is None:
                            print(f"  {WARNING} md5sum mismatch — local file may be corrupt. Re-downloading...")
                        logger.warning(f"[LocalTS] {node_name}: md5sum mismatch (local={local_md5} remote={remote_md5}), re-downloading")
                        try:
                            os.remove(local_path)
                        except OSError:
                            pass
                elif remote_md5 is None and local_md5:
                    # Remote checksum is unavailable.  Reuse only after the
                    # known remote size (when available) matched above.
                    if state_ref is None:
                        print(f"  Remote md5 unavailable; accepting size-validated local file.")
                    logger.info(f"[LocalTS] {node_name}: remote md5 unavailable, accepting local file")
                    return local_path
                else:
                    if state_ref is None:
                        print(f"  {WARNING} Could not compute md5sum — re-downloading to be safe...")
                    logger.warning(f"[LocalTS] {node_name}: md5 computation failed, re-downloading")
                    try:
                        os.remove(local_path)
                    except OSError:
                        pass

        # --- download ---
        size_hint   = f"  ({total_bytes / (1024 ** 3):.2f} GB)" if total_bytes else ""
        if state_ref is None:
            print(f"  Downloading {filename} from {node_name}{size_hint}...")
        logger.info(f"[LocalTS] Downloading {remote_path} from {node_name} ({node['ip']}) -> {local_path}")
        returncode, err_text = self._download_with_progress(node, remote_path, local_path, total_bytes,
                                                             parallel=parallel, print_lock=print_lock,
                                                             state_ref=state_ref)
        if returncode == -1:
            if state_ref is None:
                print(f"  {FAIL} SCP download timed out for {node_name}")
            logger.error(f"[LocalTS] SCP download timed out for {node_name}")
            try:
                os.remove(local_path)
            except OSError:
                pass
            return None
        if returncode != 0:
            if state_ref is None:
                print(f"  {FAIL} SCP download failed for {node_name}: {err_text.strip()}")
            logger.error(f"[LocalTS] SCP download failed for {node_name}: {err_text.strip()}")
            try:
                os.remove(local_path)
            except OSError:
                pass
            return None

        if not os.path.exists(local_path):
            if state_ref is None:
                print(f"  {FAIL} Download appeared to succeed but file not found: {local_path}")
            logger.error(f"[LocalTS] File missing after download: {local_path}")
            return None

        actual_size = os.path.getsize(local_path)
        if actual_size <= 0 or (total_bytes and actual_size != total_bytes):
            if state_ref is None:
                print(
                    f"  {FAIL} Downloaded file size is invalid "
                    f"(expected {total_bytes or 'unknown'}, received {actual_size} bytes)"
                )
            logger.error(
                f"[LocalTS] Downloaded file size invalid for {node_name}: "
                f"expected={total_bytes} actual={actual_size}"
            )
            try:
                os.remove(local_path)
            except OSError:
                pass
            return None

        if state_ref is None:
            print(f"  {PASS} Downloaded {filename} ({os.path.getsize(local_path) / (1024**3):.2f} GB)")
        logger.info(f"[LocalTS] Download complete: {local_path}")
        return local_path

    def cleanup_node_local_dir(self, node_name):
        """Remove the local staging directory for a node after validation is complete."""
        node_dir = self._node_staging_dir(node_name)
        if os.path.exists(node_dir):
            try:
                import shutil
                shutil.rmtree(node_dir)
                logger.info(f"[LocalTS] Cleaned up local staging dir: {node_dir}")
            except Exception as e:
                logger.warning(f"[LocalTS] Could not remove {node_dir}: {e}")


def _check_local_disk_space(staging_dir, ts_sizes_bytes):
    """
    Evaluate local disk space against the set of tech support files to be processed.

    For each tech support the space requirement is:
        download size  +  extracted size (download * EXPANSION_FACTOR)
        = ts_size * (1 + EXPANSION_FACTOR)

    We check two scenarios:
      - All-at-once parallel: sum of all requirements fits in available space.
      - One-at-a-time sequential: the single largest requirement fits.

    Returns a dict:
        {
          "available_bytes": int,
          "total_required_bytes": int,   # sum of all
          "max_single_bytes": int,       # largest single ts requirement
          "can_do_parallel": bool,
          "can_do_sequential": bool,
          "feasible": {node_name: bool, ...}  # per-node feasibility
        }
    """
    import shutil

    EXP = LocalTechSupportManager.EXTRACTION_EXPANSION_FACTOR

    os.makedirs(staging_dir, exist_ok=True)
    stat = shutil.disk_usage(staging_dir)
    available = stat.free

    per_node_required = {name: size * (1 + EXP) for name, size in ts_sizes_bytes.items()}
    total_required = sum(per_node_required.values())
    max_single = max(per_node_required.values()) if per_node_required else 0

    can_parallel = available >= total_required
    can_sequential = available >= max_single

    # Per-node feasibility regardless of others
    feasible = {name: (available >= req) for name, req in per_node_required.items()}

    return {
        "available_bytes": available,
        "total_required_bytes": total_required,
        "max_single_bytes": max_single,
        "can_do_parallel": can_parallel,
        "can_do_sequential": can_sequential,
        "feasible": feasible,
        "per_node_required": per_node_required,
    }


def _collect_live_node_data(node, node_manager):
    """
    Run a small set of live SSH commands against an ND node and return a dict
    mapping command string -> stdout output.

    The dict is written to a JSON file in the staging directory before the local
    worker is launched.  The worker loads it and uses the cached outputs for checks
    that require live ND CLI data — commands that don't exist on the localhost where
    the worker executes in 4.1.x mode.

    Covers:
      - acs version / acs show nodes  (version, node-status, subnet checks)
      - df -h                          (disk-space live fallback)
      - ping -c 3 <ip>                 (ping reachability: every other node's data + mgmt IP)
    """
    live_commands = ["acs version", "acs show nodes", "df -h", "acs health"]
    data = {}

    # Build ping commands for every peer IP so check_ping_reachability fires from the right host
    other_nodes = [n for n in node_manager.nodes if n["name"] != node["name"]]
    for peer in other_nodes:
        for ip_field in ("datanetwork", "ip"):
            raw_ip = peer.get(ip_field, "")
            if not raw_ip or raw_ip == "unknown":
                continue
            ip = raw_ip.split("/")[0]  # strip CIDR notation if present
            if ip:
                # Use -6 flag for IPv6 addresses so the correct socket family is selected
                ping_flag = "-6 " if ":" in ip else ""
                live_commands.append(f"ping {ping_flag}-c 3 {ip}")

    for cmd in live_commands:
        ssh_cmd = node_manager.build_ssh_command(node["ip"], cmd, timeout=30)
        try:
            process = subprocess.Popen(ssh_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, _ = process.communicate(timeout=60)
            output = stdout.decode("utf-8", errors="replace").strip()
            if output:
                data[cmd] = output
                logger.info(f"[LocalExec] Pre-fetched '{cmd}' from {node['name']}: {len(output)} chars")
            else:
                logger.warning(f"[LocalExec] Empty output for '{cmd}' from {node['name']}")
        except Exception as exc:
            logger.error(f"[LocalExec] Failed to pre-fetch '{cmd}' from {node['name']}: {exc}")
    return data


def _local_worker_artifact_paths(node_name, staging_dir):
    """Return the run-state files used by one local worker."""
    return {
        "results": os.path.join(staging_dir, f"{node_name}_results.json"),
        "status": os.path.join(staging_dir, f"{node_name}_status.json"),
        "log": os.path.join(staging_dir, f"{node_name}_output.log"),
        "live_data": os.path.join(staging_dir, f"{node_name}_live_data.json"),
        "pid": os.path.join(staging_dir, f"{node_name}_worker.pid"),
    }


def _remove_local_artifact(path):
    """Remove one stale local-run file, returning False on a real error."""
    try:
        if os.path.lexists(path):
            os.remove(path)
        return True
    except OSError as exc:
        logger.error(f"[LocalExec] Could not remove stale artifact {path}: {exc}")
        return False


def _terminate_local_worker(node_name, staging_dir):
    """Safely stop a tracked local worker process group, if one is running."""
    pid_file = _local_worker_artifact_paths(node_name, staging_dir)["pid"]
    with _LOCAL_WORKER_PROCESSES_LOCK:
        tracked_process = _LOCAL_WORKER_PROCESSES.get(node_name)

    if tracked_process is not None:
        returncode = tracked_process.poll()
        if returncode is not None:
            try:
                tracked_process.wait(timeout=0)
            except Exception:
                pass
            with _LOCAL_WORKER_PROCESSES_LOCK:
                _LOCAL_WORKER_PROCESSES.pop(node_name, None)
            _remove_local_artifact(pid_file)
            return True
        pid = tracked_process.pid
    else:
        if not os.path.exists(pid_file):
            return True

        try:
            with open(pid_file, "r") as stream:
                pid = int(stream.read().strip())
            if pid <= 1:
                raise ValueError("invalid PID")
        except (OSError, ValueError) as exc:
            logger.warning(f"[LocalExec] Ignoring invalid worker PID file for {node_name}: {exc}")
            _remove_local_artifact(pid_file)
            return True

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        if tracked_process is not None:
            try:
                tracked_process.wait(timeout=0)
            except Exception:
                pass
            with _LOCAL_WORKER_PROCESSES_LOCK:
                _LOCAL_WORKER_PROCESSES.pop(node_name, None)
        _remove_local_artifact(pid_file)
        return True
    except PermissionError as exc:
        logger.error(f"[LocalExec] Cannot inspect worker PID {pid} for {node_name}: {exc}")
        return False

    if tracked_process is None:
        # Do not signal a recycled/unrelated PID.  Local mode is Linux-only in
        # practice, so /proc gives us a reliable identity check before killpg().
        cmdline_path = f"/proc/{pid}/cmdline"
        try:
            with open(cmdline_path, "rb") as stream:
                cmdline = stream.read().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        except OSError as exc:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                _remove_local_artifact(pid_file)
                return True
            except OSError:
                pass
            logger.warning(f"[LocalExec] Could not verify worker PID {pid} for {node_name}: {exc}")
            return False

        if "worker_functions.py" not in cmdline or node_name not in cmdline:
            logger.warning(
                f"[LocalExec] PID {pid} no longer belongs to the worker for {node_name}; "
                "leaving the process untouched"
            )
            _remove_local_artifact(pid_file)
            return True

    logger.warning(f"[LocalExec] Terminating local worker PID {pid} for {node_name}")
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        if tracked_process is not None:
            try:
                tracked_process.wait(timeout=0)
            except Exception:
                pass
            with _LOCAL_WORKER_PROCESSES_LOCK:
                _LOCAL_WORKER_PROCESSES.pop(node_name, None)
        _remove_local_artifact(pid_file)
        return True
    except OSError as exc:
        logger.error(f"[LocalExec] Could not terminate worker PID {pid} for {node_name}: {exc}")
        return False

    for _ in range(50):
        if tracked_process is not None and tracked_process.poll() is not None:
            try:
                tracked_process.wait(timeout=0)
            except Exception:
                pass
            with _LOCAL_WORKER_PROCESSES_LOCK:
                _LOCAL_WORKER_PROCESSES.pop(node_name, None)
            _remove_local_artifact(pid_file)
            return True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            if tracked_process is not None:
                try:
                    tracked_process.wait(timeout=0)
                except Exception:
                    pass
                with _LOCAL_WORKER_PROCESSES_LOCK:
                    _LOCAL_WORKER_PROCESSES.pop(node_name, None)
            _remove_local_artifact(pid_file)
            return True
        except PermissionError:
            break
        time.sleep(0.1)

    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        logger.error(f"[LocalExec] Could not force-stop worker PID {pid} for {node_name}: {exc}")
        return False

    if tracked_process is not None:
        try:
            tracked_process.wait(timeout=1)
        except Exception:
            pass
        with _LOCAL_WORKER_PROCESSES_LOCK:
            _LOCAL_WORKER_PROCESSES.pop(node_name, None)
    _remove_local_artifact(pid_file)
    return True


def _reap_local_worker(node_name, staging_dir):
    """Reap a normally completed local worker and remove its PID file."""
    with _LOCAL_WORKER_PROCESSES_LOCK:
        process = _LOCAL_WORKER_PROCESSES.get(node_name)
    if process is None:
        return _remove_local_artifact(
            _local_worker_artifact_paths(node_name, staging_dir)["pid"]
        )
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        # A results file is the completion marker, but give the process a bounded
        # grace period before stopping an unexpectedly lingering worker.
        return _terminate_local_worker(node_name, staging_dir)
    except Exception as exc:
        logger.warning(f"[LocalExec] Could not reap worker for {node_name}: {exc}")
        return False
    with _LOCAL_WORKER_PROCESSES_LOCK:
        _LOCAL_WORKER_PROCESSES.pop(node_name, None)
    return _remove_local_artifact(
        _local_worker_artifact_paths(node_name, staging_dir)["pid"]
    )


def _clear_stale_local_node_artifacts(node_name, staging_dir, results_dir=None):
    """Clear old worker metadata/results without deleting a reusable archive."""
    stopped = _terminate_local_worker(node_name, staging_dir)
    paths = _local_worker_artifact_paths(node_name, staging_dir)
    cleared = True
    for key in ("results", "status", "log", "live_data"):
        cleared = _remove_local_artifact(paths[key]) and cleared

    if results_dir:
        for suffix in ("_results.json", "_output.log"):
            path = os.path.join(results_dir, f"{node_name}{suffix}")
            cleared = _remove_local_artifact(path) and cleared

    return stopped and cleared


def _run_worker_locally(node_name, local_ts_path, nd_version, operation, staging_dir, worker_script_path,
                        live_data_file=None):
    """
    Run worker_functions.py on the local machine against a locally-held tech support.

    The worker script is invoked with:
        argv[5] = base_dir   (staging_dir — keeps all output inside the CWD)
        argv[6] = live_data  (optional path to a JSON file with pre-fetched live ND
                              CLI outputs so checks like version/node-status/ping/subnet
                              still work when the worker runs on localhost)

    Returns True if the script was launched (not necessarily completed).
    """
    # Ensure staging dir exists; the worker will create its own sub-directories inside it
    os.makedirs(staging_dir, exist_ok=True)
    if not os.path.isfile(worker_script_path):
        logger.error(f"[LocalExec] Worker script not found: {worker_script_path}")
        return False
    if not os.path.isfile(local_ts_path):
        logger.error(f"[LocalExec] Downloaded tech support not found: {local_ts_path}")
        return False

    paths = _local_worker_artifact_paths(node_name, staging_dir)
    log_file = paths["log"]
    status_file = paths["status"]

    # A prior results file must never make a rerun appear complete before the
    # newly launched worker has processed the current archive.
    if not _terminate_local_worker(node_name, staging_dir):
        return False
    for key in ("results", "status", "log", "pid"):
        if not _remove_local_artifact(paths[key]):
            return False

    # Seed a status file immediately so the monitor loop doesn't see an empty state
    init_status = {"status": "initializing", "current_operation": "Starting local validation", "progress": 0,
                   "node_name": node_name, "last_updated": datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    try:
        with open(status_file, 'w') as f:
            json.dump(init_status, f)
    except Exception as exc:
        logger.error(f"[LocalExec] Could not initialize worker status for {node_name}: {exc}")
        return False

    python_cmd = "python3"
    try:
        subprocess.run([python_cmd, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    except Exception:
        python_cmd = "python"

    # Pass staging_dir as argv[5] and optional live_data_file as argv[6].  Launch
    # directly (no shell) and start a new session so the PID/process group can be
    # safely tracked and terminated if monitoring times out.
    # Run from beside the archive and pass relative archive/base paths.  The
    # standalone worker contains legacy shell-based checks; keeping their path
    # operands free of the caller's absolute CWD prevents a directory such as
    # "upgrade scripts" from being split by those commands.  Worker results
    # still resolve to the same absolute staging_dir files collected below.
    worker_cwd = os.path.dirname(os.path.abspath(local_ts_path))
    worker_tech_path = os.path.basename(local_ts_path)
    worker_base_dir = os.path.relpath(os.path.abspath(staging_dir), worker_cwd)

    argv = [
        python_cmd,
        "-u",
        worker_script_path,
        operation,
        worker_tech_path,
        nd_version or "unknown",
        node_name,
        worker_base_dir,
    ]
    if live_data_file:
        argv.append(live_data_file)

    process = None
    try:
        with open(log_file, "w") as log_stream:
            log_stream.write(f"[Starting local worker at {datetime.now().isoformat()}]\n")
            log_stream.flush()
            # The worker never uses SSH: do not hand it the rescue-user password.
            worker_env = os.environ.copy()
            worker_env.pop("SSHPASS", None)
            if _NDO_CONTEXT:
                worker_env["ND_PREUPGRADE_COLLECT_NDO"] = "1"
            else:
                # Never let an inherited variable enable NDO collection without --ndo.
                worker_env.pop("ND_PREUPGRADE_COLLECT_NDO", None)
            ndo_worker_kwargs = {"env": worker_env}
            process = subprocess.Popen(
                argv,
                **ndo_worker_kwargs,
                cwd=worker_cwd,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        with open(paths["pid"], "w") as stream:
            stream.write(str(process.pid))
        with _LOCAL_WORKER_PROCESSES_LOCK:
            _LOCAL_WORKER_PROCESSES[node_name] = process
        logger.info(
            f"[LocalExec] Launched worker PID {process.pid} for {node_name} "
            f"(log: {log_file})"
        )
        return True
    except Exception as e:
        logger.error(f"[LocalExec] Failed to launch worker for {node_name}: {e}")
        if process is not None:
            try:
                process.terminate()
            except Exception:
                pass
        _remove_local_artifact(paths["pid"])
        return False


def _check_local_worker_status(node_name, staging_dir):
    """
    Poll status/results files written by the worker script.

    Because we pass staging_dir as the worker's base_dir override (argv[5]), all
    status and results files land in staging_dir alongside the output log.
    """
    log_file = os.path.join(staging_dir, f"{node_name}_output.log")
    results_file = os.path.join(staging_dir, f"{node_name}_results.json")
    status_file = os.path.join(staging_dir, f"{node_name}_status.json")

    # Completion: results file exists (highest priority)
    if os.path.exists(results_file):
        return {"status": "complete", "current_operation": "Validation complete", "progress": 100}

    # Detect a worker that exited before producing results (missing script,
    # OOM/SIGKILL, import failure, etc.) instead of waiting the full 30 minutes.
    with _LOCAL_WORKER_PROCESSES_LOCK:
        tracked_process = _LOCAL_WORKER_PROCESSES.get(node_name)
    if tracked_process is not None:
        returncode = tracked_process.poll()
        if returncode is not None:
            return {
                "status": "error",
                "current_operation": f"Local worker exited with code {returncode} before producing results",
                "progress": 0,
                "error": True,
            }

    # Check the output log for fatal errors or completion markers
    if os.path.exists(log_file):
        try:
            with open(log_file, 'r') as f:
                log_tail = f.read()[-8192:]  # last 8 KB
            # Only treat as fatal if we see Python-level exceptions (not check-level tar warnings,
            # which the worker handles gracefully and continues past).
            if any(p in log_tail for p in ('SyntaxError', 'Traceback (most recent call last)', 'ImportError')):
                return {"status": "error", "current_operation": "Worker script error", "progress": 0, "error": True}
            if 'Validation complete on node' in log_tail:
                return {"status": "complete", "current_operation": "Validation complete", "progress": 100}
        except Exception:
            pass

    # Parse status file written by the worker
    if os.path.exists(status_file):
        try:
            with open(status_file, 'r') as f:
                data = json.load(f)
            if data.get("status") == "complete":
                return {"status": "complete", "current_operation": "Validation complete", "progress": 100}
            return data
        except Exception:
            pass

    return {"status": "initializing", "current_operation": "Starting...", "progress": 5}


def _collect_local_worker_results(node_name, staging_dir, results_dir):
    """
    Read the results JSON from staging_dir (where the worker wrote it via the
    base_dir override) and persist it to the final-results directory.
    Returns the parsed dict or None.
    """
    results_file = os.path.join(staging_dir, f"{node_name}_results.json")
    if not os.path.exists(results_file):
        logger.warning(f"[LocalExec] Results file not found at {results_file}")
        return None
    try:
        with open(results_file, 'r') as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("checks"), dict) or not data["checks"]:
            logger.error(
                f"[LocalExec] Results file for {node_name} has no non-empty checks object: "
                f"{results_file}"
            )
            return None
        if data.get("node_name") not in (None, node_name):
            logger.error(
                f"[LocalExec] Results node mismatch: expected {node_name}, "
                f"received {data.get('node_name')}"
            )
            return None
        for check_name, check_result in data["checks"].items():
            if not isinstance(check_result, dict):
                logger.error(
                    f"[LocalExec] Invalid check result '{check_name}' for {node_name}: "
                    "expected an object"
                )
                return None
            if check_result.get("status") not in ("PASS", "WARNING", "FAIL"):
                logger.error(
                    f"[LocalExec] Invalid status for '{check_name}' on {node_name}: "
                    f"{check_result.get('status')}"
                )
                return None
            details = check_result.get("details")
            if not isinstance(details, list) or any(not isinstance(item, str) for item in details):
                logger.error(
                    f"[LocalExec] Invalid details for '{check_name}' on {node_name}: "
                    "expected a list of strings"
                )
                return None
        os.makedirs(results_dir, exist_ok=True)
        if _NDO_CONTEXT:
            _NDO_CONTEXT.collect_local(staging_dir, results_dir, data)
        dest = os.path.join(results_dir, f"{node_name}_results.json")
        with open(dest, 'w') as f:
            json.dump(data, f, indent=2)
        log_src = os.path.join(staging_dir, f"{node_name}_output.log")
        if os.path.exists(log_src):
            import shutil
            shutil.copy2(log_src, os.path.join(results_dir, f"{node_name}_output.log"))
        return data
    except Exception as e:
        logger.error(f"[LocalExec] Could not collect results for {node_name}: {e}")
        return None


def _local_techsupport_failure_result(node_name, detail, explanation, recommendation=None):
    """Build a reportable per-node failure for the 4.1.x local workflow."""
    if recommendation is None:
        recommendation = (
            "Review final-results/nd_validation_debug.log, correct the local "
            "download or worker error, and rerun validation for this node."
        )
    return {
        "node_name": node_name,
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "checks": {
            "techsupport": {
                "status": "FAIL",
                "details": [detail],
                "explanation": explanation,
                "recommendation": recommendation,
            }
        }
    }


def _persist_local_node_result(node_result, results_dir):
    """Persist an aggregate node result so bundles cannot retain an older result."""
    node_name = node_result.get("node_name") if isinstance(node_result, dict) else None
    if not node_name:
        logger.error("[LocalExec] Cannot persist a node result without node_name")
        return False
    try:
        os.makedirs(results_dir, exist_ok=True)
        destination = os.path.join(results_dir, f"{node_name}_results.json")
        fd, temporary_path = tempfile.mkstemp(
            prefix=f".{node_name}_results_", suffix=".tmp", dir=results_dir
        )
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(node_result, stream, indent=2)
                stream.write("\n")
            os.replace(temporary_path, destination)
        except Exception:
            try:
                os.remove(temporary_path)
            except OSError:
                pass
            raise
        return True
    except Exception as exc:
        logger.error(f"[LocalExec] Could not persist result for {node_name}: {exc}")
        return False


def _run_api_checks(node_manager, version, password, domain="DefaultAuth", api_username=None, api_password=None):
    """
    Run the cluster-level API checks (telemetry_inband_epg and nxapi_cert_verify_state)
    and return the (api_check_result, api_check_results) tuple.

    Extracted from process_all_nodes() so that process_all_nodes_local() can reuse the
    exact same check logic without duplication.

    Returns:
        api_check_result  - combined {status, details, ...} dict
        api_check_results - {check_name: result_dict} per-check dict
    """
    api_check_result = {"status": "NOTRUN"}
    api_check_results = {}
    running_deployment_mode = node_manager.get_running_deployment_mode()

    if not password:
        logger.warning("[API] No password provided for API check")
        api_check_result = APICheckResult.set_warning(
            "telemetry_inband_epg",
            "Password not provided for API check",
            recommendation=f"Ensure password is provided to run API validation.\n\n{MANUAL_VERIFICATION_STEPS}"
        )
        return api_check_result, api_check_results

    if not version:
        logger.warning("[API] ND version not available for API check")
        api_check_result = APICheckResult.set_warning(
            "telemetry_inband_epg",
            "Could not determine ND version for API check",
            recommendation=f"Verify ND version and run check manually if needed.\n\n{MANUAL_VERIFICATION_STEPS}"
        )
        return api_check_result, api_check_results

    _api_user = api_username or "admin"
    _api_pass = api_password or password
    try:
        api_client = NDAPIClient(node_manager.nd_ip, _api_user, _api_pass, domain=domain)
        auth_success, error_type, error_message = api_client.authenticate()

        # On AUTH_FAILURE with the default domain, prompt the user to enter a custom
        # login domain and retry once.  Also collects API username/password since a
        # non-default domain may require different credentials from rescue-user.
        if not auth_success and error_type == 'AUTH_FAILURE' and domain == "DefaultAuth":
            if sys.stdin.isatty():
                print(f"\n{WARNING} Authentication failed using domain 'DefaultAuth'.")
                print("  Your ND may be configured with a non-default login domain (e.g. LDAP, TACACS+).")
                print("  Contact your ND administrator for the configured login domain name.")
                print("  Tip: Re-run with --domain/--api-username and the ND_API_PASSWORD environment variable to skip these prompts next time.")
                retry_domain = input("  Enter login domain (or press Enter to skip): ").strip()
                if retry_domain:
                    _u = input(f"  Enter API username for domain '{retry_domain}' [admin]: ").strip()
                    _api_user = _u if _u else "admin"
                    _p = getpass.getpass(f"  Enter API password for '{_api_user}@{retry_domain}' (press Enter to use rescue-user password): ")
                    _api_pass = _p if _p else password
                    api_client = NDAPIClient(node_manager.nd_ip, _api_user, _api_pass, domain=retry_domain)
                    auth_success, error_type, error_message = api_client.authenticate()

        if _NDO_CONTEXT:
            _NDO_CONTEXT.api_client = api_client

        if not auth_success:
            logger.error(f"[API] Authentication failed: {error_type} - {error_message}")
            if error_type == 'AUTH_FAILURE':
                conn_details = f"Authentication failed: {error_message}"
                conn_explanation = "Invalid credentials or authentication rejected by ND API"
                conn_recommendation = f"Verify the admin username and password are correct.\n\n{MANUAL_VERIFICATION_STEPS}"
            elif error_type == 'CONNECTION_FAILURE':
                conn_details = f"Cannot connect to {node_manager.nd_ip}:443 - {error_message}"
                conn_explanation = "Cannot establish connection to ND management interface (port 443 unreachable)"
                conn_recommendation = f"Verify port 443 on ND is accessible from device running the script.\n\n{MANUAL_VERIFICATION_STEPS}"
            elif error_type == 'TIMEOUT':
                conn_details = f"Connection timeout to {node_manager.nd_ip}:443"
                conn_explanation = "Connection attempt to ND management interface timed out"
                conn_recommendation = f"Check network connectivity, firewall rules, and ND system health.\n\n{MANUAL_VERIFICATION_STEPS}"
            else:
                conn_details = f"Failed to authenticate to ND API: {error_message}"
                conn_explanation = "Could not authenticate to ND management interface"
                conn_recommendation = f"Verify admin credentials and API accessibility.\n\n{MANUAL_VERIFICATION_STEPS}"

            # Derive version tuple once for version-gated check filtering
            _ver = get_version_tuple(version) if version else (0, 0, 0, '')
            _maj, _min = _ver[0], _ver[1]

            # telemetry_inband_epg: only 3.2.x (4.2.x+ addressed the root cause)
            if version and not (_maj == 3 and _min == 2):
                api_check_results["telemetry_inband_epg"] = APICheckResult.set_pass(
                    "telemetry_inband_epg", f"ND version {version} is not 3.2.x, check not applicable"
                )
            else:
                api_check_results["telemetry_inband_epg"] = APICheckResult.set_warning(
                    "telemetry_inband_epg", conn_details,
                    explanation=conn_explanation, recommendation=conn_recommendation
                )
            # nxapi_cert_verify_state: only 3.2.x
            if version and not (_maj == 3 and _min == 2):
                api_check_results["nxapi_cert_verify_state"] = APICheckResult.set_pass(
                    "nxapi_cert_verify_state", f"ND version {version} != 3.2, check not applicable"
                )
            else:
                api_check_results["nxapi_cert_verify_state"] = APICheckResult.set_warning(
                    "nxapi_cert_verify_state", conn_details,
                    explanation=conn_explanation, recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
                )
            # smtp_host: ND 4.x
            api_check_results["smtp_host"] = APICheckResult.set_warning(
                "smtp_host", conn_details,
                explanation=conn_explanation,
                recommendation="Verify every SMTP email server under Admin > System Settings > General > Email has a valid hostname or IP address."
            ) if not (version and get_version_tuple(version)[0] < 4) else APICheckResult.set_pass(
                "smtp_host", f"ND version {version} is not 4.x, check not applicable"
            )
            # epl_retention: recommendation only; not verified without API access
            api_check_results["epl_retention"] = APICheckResult.set_pass(
                "epl_retention", "Endpoint Locator retention not verified (API login failed)"
            )
            # l4l7_service_function_duplicates: any NDFC release
            api_check_results["l4l7_service_function_duplicates"] = APICheckResult.set_warning(
                "l4l7_service_function_duplicates", conn_details,
                explanation=conn_explanation, recommendation=L4L7_DUPLICATE_MANUAL_STEPS
            )
            # reserved_tenant_names: only 3.2.x or 4.1.x
            mode_shortcut = _reserved_tenant_mode_shortcut(version, running_deployment_mode)
            if mode_shortcut is not None:
                api_check_results["reserved_tenant_names"] = mode_shortcut
            elif version and not ((_maj == 3 and _min == 2) or (_maj == 4 and _min == 1)):
                api_check_results["reserved_tenant_names"] = APICheckResult.set_pass(
                    "reserved_tenant_names", f"ND version {version} is not 3.2.x or 4.1.x, check not applicable"
                )
            else:
                api_check_results["reserved_tenant_names"] = APICheckResult.set_warning(
                    "reserved_tenant_names", conn_details,
                    explanation=conn_explanation,
                    recommendation="Verify API connectivity and check tenant names manually before upgrade."
                )

            statuses = [r["status"] for r in api_check_results.values()]
            api_check_result = {
                "status": "FAIL" if "FAIL" in statuses else "WARNING" if "WARNING" in statuses else "PASS",
                "details": [d for r in api_check_results.values() for d in r.get("details", [])],
                "explanation": conn_explanation,
                "recommendation": conn_recommendation,
                "reference": None
            }
            return api_check_result, api_check_results

        logger.info(f"[API] Running telemetry_inband_epg check (ND version {version})")
        result = check_telemetry_inband_epg(api_client, version)
        api_check_results["telemetry_inband_epg"] = result
        logger.info(f"[API] telemetry_inband_epg: {result['status']}")

        logger.info(f"[API] Running nxapi_cert_verify_state check (ND version {version})")
        result = check_nxapi_cert_verify_state(api_client, version)
        api_check_results["nxapi_cert_verify_state"] = result
        logger.info(f"[API] nxapi_cert_verify_state: {result['status']}")

        logger.info(f"[API] Running l4l7_service_function_duplicates check (ND version {version})")
        result = check_l4l7_service_function_duplicates(api_client, version)
        api_check_results["l4l7_service_function_duplicates"] = result
        logger.info(f"[API] l4l7_service_function_duplicates: {result['status']}")

        logger.info(f"[API] Running smtp_host check (ND version {version})")
        result = check_smtp_host(api_client, version)
        api_check_results["smtp_host"] = result
        logger.info(f"[API] smtp_host: {result['status']}")

        logger.info(f"[API] Running epl_retention check (ND version {version})")
        result = check_epl_retention(api_client, version)
        api_check_results["epl_retention"] = result
        logger.info(f"[API] epl_retention: {result['status']}")

        logger.info(f"[API] Running reserved_tenant_names check (ND version {version})")
        result = check_reserved_tenant_names(
            api_client, version, deployment_mode=running_deployment_mode
        )
        api_check_results["reserved_tenant_names"] = result
        logger.info(f"[API] reserved_tenant_names: {result['status']}")

        statuses = [r["status"] for r in api_check_results.values()]
        combined_status = "FAIL" if "FAIL" in statuses else "WARNING" if "WARNING" in statuses else "PASS"
        combined_details = []
        for r in api_check_results.values():
            combined_details.extend(r.get("details", []))
        combined_explanation = combined_recommendation = combined_reference = None
        for r in api_check_results.values():
            if r["status"] in ("FAIL", "WARNING") and (r.get("explanation") or r.get("recommendation")):
                combined_explanation = r.get("explanation")
                combined_recommendation = r.get("recommendation")
                combined_reference = r.get("reference")
                break
        api_check_result = {
            "status": combined_status,
            "details": combined_details,
            "explanation": combined_explanation,
            "recommendation": combined_recommendation,
            "reference": combined_reference
        }

    except Exception as exc:
        logger.exception(f"[API] Error during API check: {exc}")
        api_check_result = APICheckResult.set_warning(
            "telemetry_inband_epg",
            f"API check error: {exc}",
            explanation="An unexpected error occurred during API validation",
            recommendation=f"Check logs and verify API connectivity.\n\n{MANUAL_VERIFICATION_STEPS}",
            reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
        )

    return api_check_result, api_check_results


def process_all_nodes_local(node_manager, tech_choice, version=None, password=None, debug_mode=False, skipped_nodes_info=None, storage_check_result=None, domain="DefaultAuth", api_username=None, api_password=None):
    """
    4.1.x execution path: download tech supports locally, run worker_functions.py
    on the local machine.

    Behaviour mirrors process_all_nodes() from the user's perspective: the same
    interactive tech-support menu, the same parallelism model, and the same final
    report.  The difference is purely mechanical:
      1. Tech supports are SCPed from each ND node to ./nd-preupgrade-local-ts/<node>/
      2. worker_functions.py is invoked locally (subprocess) pointing at the local file
      3. Local space is checked upfront; nodes that cannot fit are skipped with a warning
      4. Per-node local staging dirs are cleaned up immediately after results are collected
    """
    process_start_time = time.time()

    if storage_check_result is None:
        storage_check_result = {"status": "NOTRUN"}
    if skipped_nodes_info is None:
        skipped_nodes_info = {'disk_space_issues': [], 'large_log_files': []}

    resources = check_system_resources()
    max_concurrent_nodes = resources.get("recommended_parallelism", 2)

    nodes = list(node_manager.nodes)
    tech_manager = TechSupportManager(node_manager)
    local_ts_mgr = LocalTechSupportManager(node_manager)
    results_dir = os.path.join(os.getcwd(), "final-results")
    staging_dir = local_ts_mgr.staging_dir
    worker_script_path = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker_functions.py"))

    # Remove only prior run metadata/results, never the downloaded archive in
    # staging/<node>/ (which download_tech_support may safely reuse after checks).
    # This prevents an old PASS result from completing or contaminating a rerun.
    pre_download_failures = {}
    usable_nodes = []
    for node in nodes:
        node_name = node["name"]
        if _clear_stale_local_node_artifacts(node_name, staging_dir, results_dir):
            usable_nodes.append(node)
        else:
            pre_download_failures[node_name] = _local_techsupport_failure_result(
                node_name,
                "Could not safely initialize local validation state for this node.",
                "Stale worker metadata or a prior local worker could not be cleared.",
            )
    nodes = usable_nodes

    # ---------------------------------------------------------------
    # STEP 1 — Tech support selection / generation (identical UX)
    # ---------------------------------------------------------------
    print("")
    print_section("Tech Support Selection/Generation")
    tech_support_paths = {}  # node_name -> remote path on ND node

    if tech_choice == "1":
        if _NDO_CONTEXT:
            _NDO_CONTEXT.prepare_generation(tech_manager, nodes, version, NDAPIClient,
                                            api_username, api_password or password, domain)
        print("Generating tech supports for all nodes in parallel.")
        failed_nodes = []
        with ThreadPoolExecutor(max_workers=max_concurrent_nodes) as executor:
            future_to_node = {executor.submit(tech_manager.generate_techsupport, node): node for node in nodes}
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                node_name = node["name"]
                try:
                    path = future.result()
                    if path:
                        tech_support_paths[node_name] = path
                        print(f"Generated tech support on {node_name}: {os.path.basename(path)}")
                    else:
                        failed_nodes.append(node_name)
                        logger.error(f"Failed to generate tech support on {node_name}")
                        pre_download_failures[node_name] = _local_techsupport_failure_result(
                            node_name,
                            "Tech support generation failed; local validation was not run for this node.",
                            "The Nexus Dashboard node did not return a generated tech support path.",
                        )
                except Exception as exc:
                    failed_nodes.append(node_name)
                    print(f"{FAIL} Error generating tech support for {node_name}: {exc}")
                    logger.error(f"Failed to generate tech support on {node_name}: {exc}")
                    pre_download_failures[node_name] = _local_techsupport_failure_result(
                        node_name,
                        "Tech support generation raised an error; local validation was not run for this node.",
                        "The script could not generate a tech support archive on the Nexus Dashboard node.",
                    )

        if not tech_support_paths:
            print(f"{FAIL} No tech supports were generated; local validation cannot run.")
            if not pre_download_failures:
                return {}
            print("Cluster-level API checks will continue and the failures will be included in the report.")
        if failed_nodes:
            print(f"{WARNING} Tech support generation failed on: {', '.join(failed_nodes)}")
    else:
        # Interactive selection — identical to the non-local path
        print("Checking for tech support files on all nodes...")
        node_tech_support_files = {}
        with ThreadPoolExecutor(max_workers=max_concurrent_nodes) as executor:
            future_to_node = {executor.submit(tech_manager.list_techsupport_files, node): node for node in nodes}
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                try:
                    tech_files = future.result()
                    if tech_files:
                        node_tech_support_files[node["name"]] = tech_files
                except Exception as exc:
                    print(f"{FAIL} Error listing tech support files for {node['name']}: {exc}")
                    logger.error(f"Error listing tech support files for {node['name']}: {exc}")
                    pre_download_failures[node["name"]] = _local_techsupport_failure_result(
                        node["name"],
                        "Tech support discovery failed; local validation was not run for this node.",
                        "The script could not list available tech support archives on the Nexus Dashboard node.",
                    )

        for node in nodes:
            node_name = node["name"]
            if node_name not in node_tech_support_files:
                print(f"{FAIL} No tech support files found for {node_name}")
                if node_name not in pre_download_failures:
                    pre_download_failures[node_name] = _local_techsupport_failure_result(
                        node_name,
                        "No tech support files were found; local validation was not run for this node.",
                        "Option 2 requires an existing tech support archive on each node being validated.",
                    )
                continue
            tech_files = node_tech_support_files[node_name]
            print(f"\nTech support files available on {node_name} ({node['ip']}):")
            print()
            for idx, file_info in enumerate(tech_files, 1):
                print(f"{idx}. {file_info['name']}")
                print(f"   Size: {file_info['size']}, Created: {file_info['date']}")
                print("   ")
            while True:
                try:
                    range_str = str(len(tech_files)) if len(tech_files) == 1 else f"1-{len(tech_files)}"
                    choice = input(f"\nSelect tech support file for {node_name} ({range_str}, or 0 to skip): ")
                    if choice == '0':
                        print(f"Skipping node {node_name}.")
                        break
                    idx = int(choice) - 1
                    if 0 <= idx < len(tech_files):
                        tech_support_paths[node_name] = tech_files[idx]["path"]
                        print(f"Selected: {tech_files[idx]['name']}")
                        break
                    else:
                        print(f"Please enter a number between 0 and {len(tech_files)}")
                except ValueError:
                    print("Please enter a valid number")

        if not tech_support_paths:
            if not pre_download_failures:
                print(f"{FAIL} No tech supports were selected. Exiting.")
                return {}
            print(f"{FAIL} No tech supports could be selected for local validation.")
            print("Cluster-level API checks will continue and the failures will be included in the report.")

    # Only selected/generated tech supports belong in the local workflow.  This
    # preserves an explicit option-2 skip and prevents an unselected node from
    # being submitted to a download worker with no remote path.
    nodes = [node for node in nodes if node["name"] in tech_support_paths]

    # ---------------------------------------------------------------
    # STEP 2 — Gather remote file sizes for space planning
    # ---------------------------------------------------------------
    print_section("Local Disk Space Pre-Flight Check (4.1.x mode)")
    print("Querying tech support file sizes from nodes...")

    ts_sizes_bytes = {}  # node_name -> bytes
    for node in nodes:
        node_name = node["name"]
        if node_name not in tech_support_paths:
            continue
        size = local_ts_mgr.get_remote_file_size_bytes(node, tech_support_paths[node_name])
        if size is None:
            print(f"  {WARNING} Could not determine file size for {node_name} — will attempt download anyway")
            ts_sizes_bytes[node_name] = 0
        else:
            ts_sizes_bytes[node_name] = size
            gb = size / (1024 ** 3)
            print(f"  {node_name}: {gb:.2f} GB")

    # ---------------------------------------------------------------
    # STEP 3 — Local space analysis
    # ---------------------------------------------------------------
    space = _check_local_disk_space(staging_dir, ts_sizes_bytes)
    avail_gb = space["available_bytes"] / (1024 ** 3)
    total_gb = space["total_required_bytes"] / (1024 ** 3)
    max_gb = space["max_single_bytes"] / (1024 ** 3)

    print(f"\n  Available local disk space: {avail_gb:.2f} GB")
    print(f"  Space required (all parallel, incl. extraction): {total_gb:.2f} GB")
    print(f"  Space required (largest single tech support): {max_gb:.2f} GB")

    # Identify nodes that physically cannot fit even sequentially
    infeasible_nodes = [n for n, ok in space["feasible"].items() if not ok and ts_sizes_bytes.get(n, 0) > 0]
    feasible_node_names = [n for n in tech_support_paths if n not in infeasible_nodes]

    if infeasible_nodes:
        print(f"\n{WARNING} The following tech support(s) are too large to process on this machine:")
        for n in infeasible_nodes:
            req_gb = space["per_node_required"].get(n, 0) / (1024 ** 3)
            print(f"    {n}: requires ~{req_gb:.2f} GB (download + extraction), only {avail_gb:.2f} GB available")

        if not feasible_node_names:
            print(f"\n{FAIL} No tech supports can be processed given available disk space. Exiting.")
            return {}

        print(f"\nThe following tech support(s) can be processed: {', '.join(feasible_node_names)}")
        while True:
            choice = input(f"\nWould you like to proceed with {', '.join(feasible_node_names)} only? (y/n): ").lower().strip()
            if choice in ('y', 'yes'):
                print("Proceeding with feasible nodes...")
                # Drop infeasible nodes from the working set
                for n in infeasible_nodes:
                    tech_support_paths.pop(n, None)
                    ts_sizes_bytes.pop(n, None)
                nodes = [nd for nd in nodes if nd["name"] in tech_support_paths]
                break
            elif choice in ('n', 'no'):
                print("Validation cancelled by user.")
                return {}
            else:
                print("Please enter 'y' or 'n'.")

    # Determine parallelism
    if space["can_do_parallel"]:
        effective_concurrency = max_concurrent_nodes
        print(f"\n{PASS} Sufficient local space for parallel processing.")
    else:
        effective_concurrency = 1
        print(f"\n{WARNING} Insufficient space for full parallel processing — falling back to sequential (1 at a time).")

    print(f"  Processing concurrency: {effective_concurrency}")

    # ---------------------------------------------------------------
    # STEP 4 — Download and analyse (per batch)
    # ---------------------------------------------------------------
    nodes_batches = []
    for i in range(0, len(nodes), effective_concurrency):
        nodes_batches.append(nodes[i:i + effective_concurrency])

    all_results = dict(pre_download_failures)
    overall_status = "FAIL" if pre_download_failures else "PASS"

    print_section("Downloading Tech Supports and Starting Local Validation")

    for batch_num, batch in enumerate(nodes_batches, 1):
        logger.info(f"[Local] Processing batch {batch_num}/{len(nodes_batches)}")

        # --- Download all in this batch in parallel (network I/O bound) ---
        local_ts_paths = {}  # node_name -> local path

        print(f"\nDownloading tech support(s) for batch {batch_num}...")
        _is_multi_bar  = len(batch) > 1 and sys.stdout.isatty()
        _dl_print_lock = threading.Lock()
        _multi_bar     = None
        if _is_multi_bar:
            _mb_items  = [{"name": nd["name"], "total": ts_sizes_bytes.get(nd["name"], 0)} for nd in batch]
            _multi_bar = _MultiBarDisplay(_mb_items)
            _multi_bar.start()

        def _download_one(node):
            nd_name    = node["name"]
            state_ref  = _multi_bar.get_state_ref(nd_name) if _is_multi_bar else None
            local_path = None
            try:
                local_path = local_ts_mgr.download_tech_support(
                    node, tech_support_paths[nd_name],
                    parallel=(len(batch) > 1),
                    print_lock=_dl_print_lock if (len(batch) > 1 and not _is_multi_bar) else None,
                    state_ref=state_ref,
                )
                return nd_name, local_path
            finally:
                if _is_multi_bar:
                    try:
                        if local_path and os.path.exists(local_path):
                            final_sz = os.path.getsize(local_path)
                        else:
                            final_sz = state_ref.get("transferred", 0)
                    except OSError:
                        final_sz = state_ref.get("transferred", 0)
                    # Never substitute the expected remote size on failure: doing
                    # so made a zero-byte failed transfer render as 100% complete.
                    _multi_bar.mark_done(
                        nd_name,
                        success=(local_path is not None),
                        final_size=final_sz,
                    )

        _download_results = {}
        with ThreadPoolExecutor(max_workers=len(batch)) as executor:
            futures = {executor.submit(_download_one, nd): nd for nd in batch}
            for future in as_completed(futures):
                try:
                    nd_name, local_path = future.result()
                    _download_results[nd_name] = local_path
                except Exception as exc:
                    logger.error(f"Download thread error: {exc}")
                    _download_results[futures[future]["name"]] = None

        if _multi_bar:
            _multi_bar.stop()

        for nd in batch:
            nd_name    = nd["name"]
            local_path = _download_results.get(nd_name)
            if local_path:
                local_ts_paths[nd_name] = local_path
                print(f"{PASS} Downloaded tech support for {nd_name}")
            else:
                print(f"{FAIL} Download failed for {nd_name}")
                all_results[nd_name] = _local_techsupport_failure_result(
                    nd_name,
                    "Tech support download failed; local validation was not run for this node.",
                    "The selected tech support could not be copied from the Nexus Dashboard node to the local host.",
                )
                overall_status = "FAIL"

        if not local_ts_paths:
            print(f"{FAIL} No tech supports downloaded in this batch. Skipping.")
            if not debug_mode:
                for node in batch:
                    local_ts_mgr.cleanup_node_local_dir(node["name"])
            continue

        # --- Launch local workers for successfully downloaded nodes ---
        launched_nodes = []
        for node in batch:
            node_name = node["name"]
            if node_name not in local_ts_paths:
                continue
            operation = "generate" if tech_choice == "1" else "select"
            print(f"Starting local validation for {node_name}...")
            # Pre-fetch live ND CLI outputs (acs version, acs show nodes) via SSH
            # so checks that need live node data still work when the worker runs on localhost.
            live_data_file = None
            live_data = _collect_live_node_data(node, node_manager)
            if live_data:
                live_data_path = os.path.join(staging_dir, f"{node_name}_live_data.json")
                try:
                    with open(live_data_path, "w") as _f:
                        json.dump(live_data, _f)
                    live_data_file = live_data_path
                    logger.info(f"[LocalExec] Wrote live data ({len(live_data)} commands) for {node_name}")
                except Exception as _exc:
                    logger.warning(f"[LocalExec] Could not write live data for {node_name}: {_exc}")
            ok = _run_worker_locally(node_name, local_ts_paths[node_name], version, operation, staging_dir, worker_script_path, live_data_file)
            if ok:
                launched_nodes.append(node)
                print(f"{PASS} Validation started for {node_name}")
            else:
                print(f"{FAIL} Could not launch local worker for {node_name}")
                all_results[node_name] = _local_techsupport_failure_result(
                    node_name,
                    "Local tech support validation could not be started for this node.",
                    "The tech support downloaded, but the local worker process failed to launch.",
                )
                overall_status = "FAIL"

        if not launched_nodes:
            if not debug_mode:
                for node in batch:
                    local_ts_mgr.cleanup_node_local_dir(node["name"])
            continue

        # --- Monitor status (identical to display_check_results logic, against local files) ---
        print(f"\nMonitoring local validation on {len(launched_nodes)} nodes...")
        max_monitoring_time = 1800
        monitoring_interval = 2
        start_time = time.time()
        nodes_status = {}
        nodes_results = {}
        preserve_node_dirs = set()

        print(f"\nRunning validation checks on {len(launched_nodes)} Nexus Dashboard nodes...")
        while True:
            incomplete = [nd for nd in launched_nodes
                          if nodes_status.get(nd["name"]) not in ("complete", "error")]
            if not incomplete:
                break
            if (time.time() - start_time) > max_monitoring_time:
                print(f"\n{WARNING} Monitoring timed out after {max_monitoring_time // 60} minutes")
                for timed_out_node in incomplete:
                    timed_out_name = timed_out_node["name"]
                    nodes_status[timed_out_name] = "timeout"
                    if not _terminate_local_worker(timed_out_name, staging_dir):
                        preserve_node_dirs.add(timed_out_name)
                        print(
                            f"{WARNING} Could not stop the local worker for {timed_out_name}; "
                            "its staging files will be preserved."
                        )
                break

            for node in incomplete:
                node_name = node["name"]
                status = _check_local_worker_status(node_name, staging_dir)
                if status.get("error", False):
                    print(f"{FAIL} Worker error on {node_name}: {status.get('current_operation', '')}")
                    nodes_status[node_name] = "error"
                elif status["status"] == "complete":
                    if nodes_status.get(node_name) != "complete":
                        print(f"[Node {node_name}] Validation complete")
                    nodes_status[node_name] = "complete"
                else:
                    nodes_status[node_name] = status["status"]

            time.sleep(monitoring_interval)

        # --- Collect every launched node.  Missing output is itself a reportable
        # validation failure; otherwise API/storage PASS entries can mask it. ---
        for node in launched_nodes:
            node_name = node["name"]
            result = _collect_local_worker_results(node_name, staging_dir, results_dir)
            if result:
                nodes_results[node_name] = result
                _reap_local_worker(node_name, staging_dir)
                continue

            worker_status = nodes_status.get(node_name)
            if worker_status == "error":
                detail = "Local tech support validation failed; the worker did not produce results."
                explanation = "The local worker reported a fatal error while processing the downloaded tech support."
            elif worker_status == "complete":
                detail = "Local tech support validation completed without a readable results file."
                explanation = "The worker signaled completion, but its results could not be found or parsed."
            elif worker_status == "timeout":
                detail = "Local tech support validation timed out before producing results."
                explanation = "The local worker did not complete within the 30-minute monitoring limit."
            else:
                detail = "Local tech support validation ended without producing results."
                explanation = "The local worker stopped or became unavailable before results could be collected."

            if worker_status != "timeout" and not _terminate_local_worker(node_name, staging_dir):
                preserve_node_dirs.add(node_name)
                print(
                    f"{WARNING} Could not stop the local worker for {node_name}; "
                    "its staging files will be preserved."
                )

            nodes_results[node_name] = _local_techsupport_failure_result(
                node_name, detail, explanation
            )
            overall_status = "FAIL"

        if nodes_results:
            all_results.update(nodes_results)
            for node_name, res in nodes_results.items():
                for check_name, check_result in res["checks"].items():
                    if check_result["status"] == "FAIL":
                        overall_status = "FAIL"
                    elif check_result["status"] == "WARNING" and overall_status != "FAIL":
                        overall_status = "WARNING"

        # Clean up per-node local staging dirs immediately (including failed
        # downloads and launch failures) to reclaim space for the next batch.
        if not debug_mode:
            for node in batch:
                if node["name"] in preserve_node_dirs:
                    continue
                local_ts_mgr.cleanup_node_local_dir(node["name"])
                print(f"{PASS} Cleaned up local staging files for {node['name']}")

    # Defensive invariant: every selected/eligible node must contribute a node
    # result.  This makes any unforeseen local-workflow omission visible instead
    # of allowing unrelated cluster-level PASS checks to produce a green report.
    for node in nodes:
        node_name = node["name"]
        if node_name not in all_results:
            all_results[node_name] = _local_techsupport_failure_result(
                node_name,
                "Local tech support validation did not produce a result for this node.",
                "The selected node left the local validation workflow without a reportable result.",
            )
            overall_status = "FAIL"

    # ---------------------------------------------------------------
    # STEP 5 — API checks (cluster-level, identical to non-local path)
    # ---------------------------------------------------------------
    print_section("Running API Checks")
    print("Running cluster-level API checks...")
    api_check_result, api_check_results = _run_api_checks(node_manager, version, password, domain=domain, api_username=api_username, api_password=api_password)

    if api_check_result["status"] != "NOTRUN":
        if api_check_results:
            checks_dict = {
                name + "_check": {
                    "status": r["status"],
                    "details": r.get("details", []),
                    "explanation": r.get("explanation"),
                    "recommendation": r.get("recommendation"),
                    "reference": r.get("reference")
                }
                for name, r in api_check_results.items()
            }
        else:
            checks_dict = {
                "telemetry_inband_epg_check": {
                    "status": api_check_result["status"],
                    "details": api_check_result.get("details", []),
                    "explanation": api_check_result.get("explanation"),
                    "recommendation": api_check_result.get("recommendation"),
                    "reference": api_check_result.get("reference")
                }
            }
        all_results["_api_checks"] = {
            "node_name": "API Checks",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "checks": checks_dict
        }
        if api_check_result["status"] == "FAIL":
            overall_status = "FAIL"
        elif api_check_result["status"] == "WARNING" and overall_status != "FAIL":
            overall_status = "WARNING"

    # ---------------------------------------------------------------
    # STEP 6 — Storage check result passthrough + report
    # ---------------------------------------------------------------
    if storage_check_result["status"] != "NOTRUN" or storage_check_result.get("extra_checks"):
        all_results["_storage_checks"] = {
            "node_name": "Storage Device Checks",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "checks": {
                "storage_device_check": {
                    "status": storage_check_result["status"],
                    "details": storage_check_result.get("details", []),
                    "explanation": storage_check_result.get("explanation"),
                    "recommendation": storage_check_result.get("recommendation"),
                    "reference": storage_check_result.get("reference")
                }
            } if storage_check_result["status"] != "NOTRUN" else {}
        }
        _merge_extra_cluster_checks(all_results["_storage_checks"], storage_check_result)
        _cluster_statuses = _cluster_check_statuses(storage_check_result)
        if "FAIL" in _cluster_statuses:
            overall_status = "FAIL"
        elif "WARNING" in _cluster_statuses and overall_status != "FAIL":
            overall_status = "WARNING"

    total_time = time.time() - process_start_time
    timing_info = {"total_time": total_time, "node_times": {}}

    if all_results:
        for node_name, node_result in all_results.items():
            if not node_name.startswith("_"):
                _persist_local_node_result(node_result, results_dir)
        generate_report(all_results, version, overall_status, timing_info, skipped_nodes_info)
    else:
        print(f"{FAIL} No results were collected from any nodes.")

    if debug_mode:
        print(f"\n{WARNING} Debug mode: local staging directory preserved at {staging_dir}")

    return all_results


def process_all_nodes(node_manager, tech_choice, version=None, password=None, debug_mode=False, skipped_nodes_info=None, storage_check_result=None, use_local_mode=False, domain="DefaultAuth", api_username=None, api_password=None):
    """Process all nodes with validation script using optimal resource-based concurrency.

    For ND 4.1.x, delegates to process_all_nodes_local() which downloads tech supports
    to the local machine before running worker_functions.py locally.
    """
    if use_local_mode:
        return process_all_nodes_local(node_manager, tech_choice, version, password, debug_mode, skipped_nodes_info, storage_check_result, domain=domain, api_username=api_username, api_password=api_password)

    # Record process start time
    process_start_time = time.time()

    # Initialize storage_check_result if not provided
    if storage_check_result is None:
        storage_check_result = {"status": "NOTRUN"}
    logger.debug(f"[Storage] process_all_nodes() received storage_check_result: {storage_check_result}")
    
    # Check system resources to determine optimal concurrency
    resources = check_system_resources()
    max_concurrent_nodes = resources.get("recommended_parallelism", 2)
    logger.info(f"Using maximum concurrency of {max_concurrent_nodes} nodes")
    
    nodes = node_manager.nodes
    tech_manager = TechSupportManager(node_manager)
    script_manager = WorkerScriptManager(node_manager)
    
    # Initialize skipped_nodes_info if not provided
    if skipped_nodes_info is None:
        skipped_nodes_info = {'disk_space_issues': [], 'large_log_files': []}
    
    # Initialize result collections
    all_results = {}
    overall_status = "PASS"
    node_operations = {}
    successful_nodes = []
    # Store debug flag and base_dir for use at the end of script
    debug_data = {
        "enabled": debug_mode,
        "base_dir": script_manager.base_dir,
        "successful_nodes": []
    }
    
    # First, handle tech supports for all nodes based on user choice
    print("")  # Extra blank line before section
    print_section("Tech Support Selection/Generation")
    tech_support_paths = {}
    
    if tech_choice == "1":
        # Generate new tech supports IN PARALLEL for all nodes
        if _NDO_CONTEXT:
            _NDO_CONTEXT.prepare_generation(tech_manager, nodes, version, NDAPIClient,
                                            api_username, api_password or password, domain)
        print("Generating tech supports for all nodes in parallel.")
        
        # Track successful and failed nodes
        failed_nodes = []
        successful_nodes_list = []
        
        # Use ThreadPoolExecutor to generate tech supports in parallel
        try:
            with ThreadPoolExecutor(max_workers=max_concurrent_nodes) as executor:
                # Create a future for each node
                future_to_node = {executor.submit(tech_manager.generate_techsupport, node): node for node in nodes}
                
                # Process results as they complete
                for future in as_completed(future_to_node):
                    node = future_to_node[future]
                    node_name = node["name"]
                    try:
                        tech_support_path = future.result()
                        if not tech_support_path:
                            failed_nodes.append(node_name)
                            logger.error(f"Failed to generate tech support on {node_name}")
                            continue
                        tech_support_paths[node_name] = tech_support_path
                        successful_nodes_list.append(node_name)
                        print(f"Generated tech support on {node_name}: {os.path.basename(tech_support_path)}")
                        logger.info(f"Generated tech support on {node_name}")
                    except Exception as exc:
                        failed_nodes.append(node_name)
                        logger.exception(f"Error generating tech support for {node_name}: {exc}")
                        print(f"{FAIL} Error generating tech support for {node_name}: {str(exc)}")
        except KeyboardInterrupt:
            print("\n\n🛑 Tech support generation interrupted by user. Shutting down...")
            logger.warning("Tech support generation interrupted by user (Ctrl+C)")
            sys.exit(0)
        
        # Check if all nodes failed or only some
        if failed_nodes:
            if len(failed_nodes) == len(nodes):
                # All nodes failed
                error_msg = (
                    "\nTry to perform the following steps:\n"
                    "1. Generate the tech supports from the UI\n"
                    "1a. Wait for tech support generation to complete\n"
                    "2. Rerun the script and use Option 2 to select previously generated tech supports\n"
                )
                print(error_msg)
                logger.error(f"Tech support generation failed on nodes: {', '.join(failed_nodes)}")
                print(f"{FAIL} No tech supports were generated. Exiting.")
                return {}
            else:
                # Some nodes failed, but at least one succeeded
                error_msg = (
                    "\nTry to perform the following steps:\n"
                    "1. Generate the tech supports from the UI\n"
                    "1a. Wait for tech support generation to complete\n"
                    "2. Rerun the script and use Option 2 to select previously generated tech supports\n\n"
                    f"Continuing validation with successful nodes: {', '.join(successful_nodes_list)}\n"
                )
                print(error_msg)
                logger.warning(f"Tech support generation failed on nodes: {', '.join(failed_nodes)}")
                logger.warning(f"Continuing with successful nodes: {', '.join(successful_nodes_list)}")
    else:
        # Fetch tech support listings for all nodes in parallel first
        print("Checking for tech support files on all nodes...")
        node_tech_support_files = {}
        
        with ThreadPoolExecutor(max_workers=max_concurrent_nodes) as executor:
            # Start a thread for each node to fetch available tech support files
            future_to_node = {executor.submit(tech_manager.list_techsupport_files, node): node for node in nodes}
            
            # Process results as they complete
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                try:
                    tech_files = future.result()
                    if tech_files:
                        node_tech_support_files[node["name"]] = tech_files
                except Exception as exc:
                    logger.exception(f"Error listing tech support files for {node['name']}: {exc}")
                    print(f"{FAIL} Error listing tech support files for {node['name']}: {str(exc)}")
        
        # Now ask user to select tech support for each node sequentially
        # (We must do this sequentially as it's interactive)
        for node in nodes:
            node_name = node["name"]
            if node_name not in node_tech_support_files:
                print(f"{FAIL} No tech support files found for {node_name}")
                continue
                
            tech_files = node_tech_support_files[node_name]
            print(f"\nTech support files available on {node_name} ({node['ip']}):")
            print()
            for idx, file_info in enumerate(tech_files, 1):
                print(f"{idx}. {file_info['name']}")
                print(f"   Size: {file_info['size']}, Created: {file_info['date']}")
                print("   ")
            
            # Ask user to select a file
            while True:
                try:
                    range_str = str(len(tech_files)) if len(tech_files) == 1 else f"1-{len(tech_files)}"
                    choice = input(f"\nSelect tech support file for {node_name} ({range_str}, or 0 to skip): ")
                    if choice == '0':
                        print(f"Skipping node {node_name}.")
                        break
                        
                    idx = int(choice) - 1
                    if 0 <= idx < len(tech_files):
                        selected_file = tech_files[idx]["path"]
                        print(f"Selected: {tech_files[idx]['name']}")
                        tech_support_paths[node_name] = selected_file
                        break
                    else:
                        print(f"Please enter a number between 0 and {len(tech_files)}")
                except ValueError:
                    print("Please enter a valid number")
            
            if node_name not in tech_support_paths and not tech_files:
                print(f"\nNo tech support files found on {node_name}.")
                print(f"Would you like to generate a new tech support? (y/n)")
                choice = input("> ")
                
                if choice.lower() == 'y':
                    print(f"Generating tech support on {node_name}...")
                    tech_support_path = tech_manager.generate_techsupport(node)
                    if tech_support_path:
                        tech_support_paths[node_name] = tech_support_path
                        print(f"Generated tech support on {node_name}: {os.path.basename(tech_support_path)}")
                    else:
                        logger.error(f"Failed to generate tech support on {node_name}")
                        print(f"{FAIL} Failed to generate tech support on {node_name}")
                        tech_support_paths[node_name] = tech_support_path
                        print(f"Generated tech support on {node_name}: {os.path.basename(tech_support_path)}")
    
    # Check if we have any tech supports to process
    if not tech_support_paths:
        print(f"{FAIL} No tech supports were selected or generated. Exiting.")
        return {}
    
    print("")  # Extra blank line after tech support selection
    
    # PRE-FLIGHT CHECK: Verify /tmp space on all nodes before proceeding
    print_section("Pre-Flight /tmp Space Validation")
    print("Checking /tmp disk space on all nodes before extraction...")
    print("This validation ensures sufficient space for tech support extraction (70% threshold).\n")
    
    space_check_failed = False
    space_check_results = {}
    
    # Check space on all nodes that have tech supports
    for node in nodes:
        node_name = node["name"]
        if node_name not in tech_support_paths:
            continue
        
        tech_support_path = tech_support_paths[node_name]
        print(f"Checking space on {node_name}...", end=" ")
        
        has_space, current_usage, projected_usage, ts_size_gb, error_msg = node_manager.check_tmp_space(node, tech_support_path)
        space_check_results[node_name] = {
            "has_space": has_space,
            "current_usage": current_usage,
            "projected_usage": projected_usage,
            "ts_size_gb": ts_size_gb,
            "error_msg": error_msg
        }
        
        if has_space:
            print(f"{PASS}")
            print(f"  Tech support: {ts_size_gb:.2f} GB | Current: {current_usage:.1f}% | Projected: {projected_usage:.1f}%")
            # Warn if tech support is abnormally large
            if ts_size_gb > 10:
                print(f"  {WARNING} Tech support file is unusually large ({ts_size_gb:.2f} GB)")
                print(f"      This may indicate excessive logs or other issues")
        else:
            print(f"{FAIL}")
            print(f"  {error_msg}")
            if ts_size_gb > 0:
                print(f"  Tech support size: {ts_size_gb:.2f} GB")
            space_check_failed = True
    
    # If any node failed the space check, abort the entire operation
    if space_check_failed:
        print(f"\n{FAIL} Pre-flight space check FAILED on one or more nodes!")
        print("\nThe following nodes do not have sufficient /tmp space:")
        for node_name, result in space_check_results.items():
            if not result["has_space"]:
                print(f"  • {node_name}: {result['error_msg']}")
        
        print(f"\n{WARNING} ABORTING validation to prevent 'No space left on device' errors.")
        print("\nRecommended actions:")
        print("  1. Free up space on /tmp filesystem(s)")
        print("  2. Remove old tech support files or extracted directories")
        print("  3. Check for large temporary files that can be deleted")
        print("  4. Re-run this script after space has been freed")
        print(f"\nExiting without making any changes.")
        return {}
    
    print(f"\n{PASS} All nodes passed /tmp space validation!")
    print("Proceeding with worker script deployment...\n")
    
    # Get the worker script content once
    worker_script_content = get_worker_script_content()
    
    # Deploy worker scripts and process tech supports
    print_section("Deploying Worker Scripts and Starting Validation")
    
    # Deploy scripts to all nodes
    nodes_to_process = [node for node in nodes if node["name"] in tech_support_paths]
    if not nodes_to_process:
        print(f"{FAIL} No nodes found with tech supports to process.")
        return {}
    
    # Process nodes in batches based on resource capacity
    nodes_batches = []
    for i in range(0, len(nodes_to_process), max_concurrent_nodes):
        batch = nodes_to_process[i:i + max_concurrent_nodes]
        nodes_batches.append(batch)
    
    logger.info(f"Processing {len(nodes_to_process)} nodes in {len(nodes_batches)} batches")
    
    # Start API check in background thread (will run in parallel with worker nodes)
    api_check_result = {"status": "NOTRUN"}  # Default status (combined for overall_status)
    api_check_results = {}  # Per-check results for report: check_name -> result dict
    api_check_thread = None
    running_deployment_mode = node_manager.get_running_deployment_mode()
    
    # Helper function to run API check
    def run_api_check():
        try:
            if not effective_api_password:
                logger.warning("No password provided for API check")
                result = APICheckResult.set_warning(
                    "telemetry_inband_epg",
                    "Password not provided for API check",
                    recommendation=f"Ensure password is provided to run API validation.\n\n{MANUAL_VERIFICATION_STEPS}"
                )
                api_check_result.update(result)
                return
            
            if not version:
                logger.warning("[API] ND version not available for API check")
                result = APICheckResult.set_warning(
                    "telemetry_inband_epg",
                    "Could not determine ND version for API check",
                    recommendation=f"Verify ND version and run check manually if needed.\n\n{MANUAL_VERIFICATION_STEPS}"
                )
                api_check_result.update(result)
                return
            
            # Create API client and authenticate
            logger.info(f"[API] Initializing ND API client for checks")
            api_client = NDAPIClient(node_manager.nd_ip, effective_api_username, effective_api_password, domain=effective_domain)
            
            # Authenticate and get detailed error information
            auth_success, error_type, error_message = api_client.authenticate()
            
            if _NDO_CONTEXT:
                _NDO_CONTEXT.api_client = api_client

            if not auth_success:
                logger.error(f"[API] Failed to authenticate API client: {error_type} - {error_message}")

                # Provide specific error messages based on error type
                if error_type == 'AUTH_FAILURE':
                    conn_details = f"Authentication failed: {error_message}"
                    conn_explanation = "Invalid credentials or authentication rejected by ND API"
                    conn_recommendation = f"Verify the admin username and password are correct. If your ND uses a non-default login domain, re-run the script with --domain <name> (e.g. --domain LDAP).\n\n{MANUAL_VERIFICATION_STEPS}"
                elif error_type == 'CONNECTION_FAILURE':
                    conn_details = f"Cannot connect to {node_manager.nd_ip}:443 - {error_message}"
                    conn_explanation = "Cannot establish connection to ND management interface (port 443 unreachable)"
                    conn_recommendation = f"Verify port 443 on ND is accessible from device running the script. Check network connectivity and firewall rules.\n\n{MANUAL_VERIFICATION_STEPS}"
                elif error_type == 'TIMEOUT':
                    conn_details = f"Connection timeout to {node_manager.nd_ip}:443"
                    conn_explanation = "Connection attempt to ND management interface timed out"
                    conn_recommendation = f"Check network connectivity, firewall rules, and ND system health.\n\n{MANUAL_VERIFICATION_STEPS}"
                else:
                    conn_details = f"Failed to authenticate to ND API: {error_message}"
                    conn_explanation = "Could not authenticate to ND management interface"
                    conn_recommendation = f"Verify admin credentials and API accessibility. Check debug log for details.\n\n{MANUAL_VERIFICATION_STEPS}"

                # Derive version tuple once for version-gated check filtering
                _ver = get_version_tuple(version) if version else (0, 0, 0, '')
                _maj, _min = _ver[0], _ver[1]

                # telemetry_inband_epg: only 3.2.x (4.2.x+ addressed the root cause)
                if version and not (_maj == 3 and _min == 2):
                    api_check_results["telemetry_inband_epg"] = APICheckResult.set_pass(
                        "telemetry_inband_epg", f"ND version {version} is not 3.2.x, check not applicable"
                    )
                else:
                    api_check_results["telemetry_inband_epg"] = APICheckResult.set_warning(
                        "telemetry_inband_epg", conn_details,
                        explanation=conn_explanation, recommendation=conn_recommendation
                    )
                # nxapi_cert_verify_state: only 3.2.x
                if version and not (_maj == 3 and _min == 2):
                    api_check_results["nxapi_cert_verify_state"] = APICheckResult.set_pass(
                        "nxapi_cert_verify_state", f"ND version {version} != 3.2, check not applicable"
                    )
                else:
                    api_check_results["nxapi_cert_verify_state"] = APICheckResult.set_warning(
                        "nxapi_cert_verify_state", conn_details,
                        explanation=conn_explanation, recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
                    )
                # smtp_host: ND 4.x
                api_check_results["smtp_host"] = APICheckResult.set_warning(
                    "smtp_host", conn_details,
                    explanation=conn_explanation,
                    recommendation="Verify every SMTP email server under Admin > System Settings > General > Email has a valid hostname or IP address."
                ) if not (version and get_version_tuple(version)[0] < 4) else APICheckResult.set_pass(
                    "smtp_host", f"ND version {version} is not 4.x, check not applicable"
                )
                # epl_retention: recommendation only; not verified without API access
                api_check_results["epl_retention"] = APICheckResult.set_pass(
                    "epl_retention", "Endpoint Locator retention not verified (API login failed)"
                )
                # l4l7_service_function_duplicates: any NDFC release
                api_check_results["l4l7_service_function_duplicates"] = APICheckResult.set_warning(
                    "l4l7_service_function_duplicates", conn_details,
                    explanation=conn_explanation, recommendation=L4L7_DUPLICATE_MANUAL_STEPS
                )
                # reserved_tenant_names: only 3.2.x or 4.1.x
                mode_shortcut = _reserved_tenant_mode_shortcut(version, running_deployment_mode)
                if mode_shortcut is not None:
                    api_check_results["reserved_tenant_names"] = mode_shortcut
                elif version and not ((_maj == 3 and _min == 2) or (_maj == 4 and _min == 1)):
                    api_check_results["reserved_tenant_names"] = APICheckResult.set_pass(
                        "reserved_tenant_names", f"ND version {version} is not 3.2.x or 4.1.x, check not applicable"
                    )
                else:
                    api_check_results["reserved_tenant_names"] = APICheckResult.set_warning(
                        "reserved_tenant_names", conn_details,
                        explanation=conn_explanation,
                        recommendation="Verify API connectivity and check tenant names manually before upgrade."
                    )

                statuses = [r["status"] for r in api_check_results.values()]
                api_check_result.update({
                    "status": "FAIL" if "FAIL" in statuses else "WARNING" if "WARNING" in statuses else "PASS",
                    "details": [d for r in api_check_results.values() for d in r.get("details", [])],
                    "explanation": conn_explanation,
                    "recommendation": conn_recommendation,
                    "reference": None
                })
                return
            
            # Run API checks using the authenticated client
            logger.info(f"[API] Starting API check for Telemetry Inband EPG with ND version {version}")
            result = check_telemetry_inband_epg(api_client, version)
            api_check_results["telemetry_inband_epg"] = result
            if result["status"] == "FAIL":
                logger.info(f"[API] API check FAILED (telemetry_inband_epg): {result['details']}")
            elif result["status"] == "WARNING":
                logger.warning(f"[API] API check WARNING (telemetry_inband_epg): {result['details']}")
            else:
                logger.info(f"[API] API check PASSED (telemetry_inband_epg): {result['details']}")

            logger.info(f"[API] Starting API check for NXAPI cert verify state with ND version {version}")
            result = check_nxapi_cert_verify_state(api_client, version)
            api_check_results["nxapi_cert_verify_state"] = result
            if result["status"] == "FAIL":
                logger.info(f"[API] API check FAILED (nxapi_cert_verify_state): {result['details']}")
            elif result["status"] == "WARNING":
                logger.warning(f"[API] API check WARNING (nxapi_cert_verify_state): {result['details']}")
            else:
                logger.info(f"[API] API check PASSED (nxapi_cert_verify_state): {result['details']}")

            logger.info(f"[API] Starting API check for L4-L7 service function duplicates with ND version {version}")
            result = check_l4l7_service_function_duplicates(api_client, version)
            api_check_results["l4l7_service_function_duplicates"] = result
            if result["status"] == "FAIL":
                logger.info(f"[API] API check FAILED (l4l7_service_function_duplicates): {result['details']}")
            elif result["status"] == "WARNING":
                logger.warning(f"[API] API check WARNING (l4l7_service_function_duplicates): {result['details']}")
            else:
                logger.info(f"[API] API check PASSED (l4l7_service_function_duplicates): {result['details']}")

            logger.info(f"[API] Starting API check for SMTP email server hosts with ND version {version}")
            result = check_smtp_host(api_client, version)
            api_check_results["smtp_host"] = result
            if result["status"] in ("FAIL", "WARNING"):
                logger.warning(f"[API] API check {result['status']} (smtp_host): {result['details']}")
            else:
                logger.info(f"[API] API check PASSED (smtp_host): {result['details']}")

            logger.info(f"[API] Starting API check for Endpoint Locator retention with ND version {version}")
            result = check_epl_retention(api_client, version)
            api_check_results["epl_retention"] = result
            if result["status"] == "WARNING":
                logger.warning(f"[API] API check WARNING (epl_retention): {result['details']}")
            else:
                logger.info(f"[API] API check {result['status']} (epl_retention): {result['details']}")

            logger.info(f"[API] Starting API check for reserved tenant names with ND version {version}")
            result = check_reserved_tenant_names(
                api_client, version, deployment_mode=running_deployment_mode
            )
            api_check_results["reserved_tenant_names"] = result
            if result["status"] == "FAIL":
                logger.info(f"[API] API check FAILED (reserved_tenant_names): {result['details']}")
            elif result["status"] == "WARNING":
                logger.warning(f"[API] API check WARNING (reserved_tenant_names): {result['details']}")
            else:
                logger.info(f"[API] API check PASSED (reserved_tenant_names): {result['details']}")

            # Combined status: FAIL if any FAIL, else WARNING if any WARNING, else PASS
            statuses = [r["status"] for r in api_check_results.values()]
            combined_status = "FAIL" if "FAIL" in statuses else "WARNING" if "WARNING" in statuses else "PASS"
            combined_details = []
            for name, r in api_check_results.items():
                combined_details.extend(r.get("details", []))
            # Use explanation/recommendation from first failed or warning result
            combined_explanation = None
            combined_recommendation = None
            combined_reference = None
            for r in api_check_results.values():
                if r["status"] in ("FAIL", "WARNING") and (r.get("explanation") or r.get("recommendation")):
                    combined_explanation = r.get("explanation")
                    combined_recommendation = r.get("recommendation")
                    combined_reference = r.get("reference")
                    break
            api_check_result.update({
                "status": combined_status,
                "details": combined_details,
                "explanation": combined_explanation,
                "recommendation": combined_recommendation,
                "reference": combined_reference
            })
                
        except KeyboardInterrupt:
            logger.info("[API] API check interrupted by user")
            result = APICheckResult.set_warning(
                "telemetry_inband_epg",
                "API check was interrupted",
                recommendation=f"Re-run validation to complete API check.\n\n{MANUAL_VERIFICATION_STEPS}"
            )
            api_check_result.update(result)
        except Exception as e:
            logger.exception(f"[API] Error during API check: {str(e)}")
            result = APICheckResult.set_warning(
                "telemetry_inband_epg",
                f"API check error: {str(e)}",
                explanation="An unexpected error occurred during API validation",
                recommendation=f"Check logs and verify API connectivity.\n\n{MANUAL_VERIFICATION_STEPS}",
                reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
            )
            api_check_result.update(result)
    
    # Resolve the login domain interactively in the main thread, before any
    # worker-node output begins, so the prompt is never interleaved with
    # parallel processing output.  A lightweight probe auth is attempted only
    # when the default domain is being used and a TTY is present.
    effective_domain = domain
    effective_api_username = api_username or "admin"
    effective_api_password = api_password or password
    if password and version and sys.stdin.isatty() and effective_domain == "DefaultAuth":
        _probe = NDAPIClient(node_manager.nd_ip, "admin", password, domain="DefaultAuth")
        _ok, _etype, _ = _probe.authenticate()
        if not _ok and _etype == 'AUTH_FAILURE':
            print(f"\n{WARNING} Authentication failed using domain 'DefaultAuth'.")
            print("  Your ND may be configured with a non-default login domain (e.g. LDAP, TACACS+).")
            print("  Contact your ND administrator for the configured login domain name.")
            print("  Tip: Re-run with --domain/--api-username and the ND_API_PASSWORD environment variable to skip these prompts next time.")
            _retry_domain = input("  Enter login domain (or press Enter to skip): ").strip()
            if _retry_domain:
                effective_domain = _retry_domain
                _u = input(f"  Enter API username for domain '{_retry_domain}' [admin]: ").strip()
                effective_api_username = _u if _u else "admin"
                _p = getpass.getpass(f"  Enter API password for '{effective_api_username}@{_retry_domain}' (press Enter to use rescue-user password): ")
                effective_api_password = _p if _p else password

    # Start API check thread
    api_check_thread = threading.Thread(target=run_api_check, daemon=True)
    api_check_thread.start()
    logger.info("API check thread started")
    
    # Helper function to deploy and execute for one node
    def deploy_and_execute_node(node, stagger_delay=0):
        node_name = node["name"]
        tech_support_path = tech_support_paths[node_name]
        
        print(f"Deploying worker script to node {node_name}...")
        logger.info(f"Deploying worker script to node {node_name}")
        script_path = script_manager.deploy_worker_script(node, worker_script_content, stagger_delay)
        if not script_path:
            print(f"{FAIL} Failed to deploy worker script to {node_name}")
            return None
            
        print(f"{PASS} Worker script deployed to {node_name}")
        logger.info(f"Worker script deployed to node {node_name}")
        
        operation = "generate" if tech_choice == "1" else "select"
        
        print(f"Starting validation on node {node_name}...")
        logger.info(f"Executing worker script on node {node_name}")
        if script_manager.execute_worker_script(node, script_path, tech_support_path, operation, stagger_delay):
            _register_remote_worker(script_manager, node, remove_files=not debug_mode)
            print(f"{PASS} Validation started on {node_name}")
            logger.info(f"Worker script executed on node {node_name}")
            return {
                "node": node,
                "script_path": script_path,
                "tech_support_path": tech_support_path
            }
        else:
            print(f"{FAIL} Failed to execute worker script on {node_name}")
            logger.error(f"Failed to execute worker script on node {node_name}")
            return None
    
    # Process each batch of nodes
    for batch_num, batch in enumerate(nodes_batches, 1):
        logger.info(f"Processing batch {batch_num}/{len(nodes_batches)} with {len(batch)} nodes")
        
        # Use ThreadPoolExecutor to process each batch in parallel with staggered starts
        batch_results = []
        with ThreadPoolExecutor(max_workers=len(batch)) as executor:
            # Submit tasks with staggered delays to spread out SSH connections
            future_to_node = {}
            for i, node in enumerate(batch):
                stagger_delay = i * 1.5  # 1.5-second stagger between parallel starts
                future_to_node[executor.submit(deploy_and_execute_node, node, stagger_delay)] = node
                
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                try:
                    result = future.result()
                    if result:
                        node_operations[node["name"]] = result
                        successful_nodes.append(node["name"])
                        debug_data["successful_nodes"].append(node["name"])
                        batch_results.append(node)
                except Exception as exc:
                    logger.exception(f"Node {node['name']} generated an exception: {exc}")
                    print(f"{FAIL} Error processing node {node['name']}: {str(exc)}")
                    
        # If no nodes in this batch started successfully, continue to next batch
        if not batch_results:
            logger.warning(f"No nodes in batch {batch_num} were successfully started")
            continue
            
        # Monitor validation progress for current batch
        print(f"\nMonitoring validation progress on {len(batch_results)} nodes in batch {batch_num}...")
        
        # Use the updated display check results function to show progress
        batch_node_results = display_check_results(batch_results, script_manager)
        
        # Collect results from this batch
        if batch_node_results:
            all_results.update(batch_node_results)
            
            # Update overall status based on this batch's results
            for node_name, results in batch_node_results.items():
                for check_name, check_result in results["checks"].items():
                    if check_result["status"] == "FAIL":
                        overall_status = "FAIL"
                    elif check_result["status"] == "WARNING" and overall_status != "FAIL":
                        overall_status = "WARNING"
    
    # After results collection, cleanup unless debug mode is enabled
    if not debug_mode and successful_nodes:
        print_section("Cleaning Up Temporary Files")
        print(f"Cleaning up temporary files from {len(successful_nodes)} nodes...")
        
        cleanup_results = []
        with ThreadPoolExecutor(max_workers=max_concurrent_nodes) as executor:
            # Only clean up nodes that were successfully processed
            nodes_to_cleanup = [node for node in nodes if node["name"] in successful_nodes]
            
            # Submit cleanup tasks with staggered delays to spread out SSH connections
            future_to_node = {}
            for i, node in enumerate(nodes_to_cleanup):
                stagger_delay = i * 1.5  # 1.5-second stagger between parallel starts
                future_to_node[executor.submit(script_manager.cleanup_node_directory, node, stagger_delay)] = node
            
            for future in as_completed(future_to_node):
                node = future_to_node[future]
                try:
                    success = future.result()
                    if success:
                        print(f"{PASS} Cleaned up temporary files on {node['name']}")
                    else:
                        print(f"{WARNING} Failed to clean up temporary files on {node['name']}")
                except Exception as exc:
                    logger.exception(f"Error cleaning up node {node['name']}: {exc}")
                    print(f"{WARNING} Error cleaning up temporary files on {node['name']}: {str(exc)}")
    
    _forget_remote_workers()
    print("")  # Extra blank line after cleanup section
    
    # Wait for API check to complete
    if api_check_thread and api_check_thread.is_alive():
        print_section("Waiting for API Check Completion")
        print("Waiting for API checks to complete...")
        api_check_thread.join(timeout=60)  # Wait up to 60 seconds
        
        if api_check_thread.is_alive():
            logger.warning("API check did not complete within timeout period")
            print(f"{WARNING} API check timed out")
            api_check_result.update({
                "status": "WARNING",
                "details": ["API check did not complete within timeout period"],
                "explanation": None,
                "recommendation": "Run API check manually or increase timeout",
                "reference": "http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
            })
        else:
            print(f"{PASS} API check completed")
    
    # Add API check result to all_results if it was run
    if api_check_result["status"] != "NOTRUN":
        # Build checks dict: per-check results when available, else single result (early-return path)
        if api_check_results:
            checks_dict = {
                name + "_check": {
                    "status": r["status"],
                    "details": r.get("details", []),
                    "explanation": r.get("explanation"),
                    "recommendation": r.get("recommendation"),
                    "reference": r.get("reference")
                }
                for name, r in api_check_results.items()
            }
        else:
            checks_dict = {
                "telemetry_inband_epg_check": {
                    "status": api_check_result["status"],
                    "details": api_check_result["details"],
                    "explanation": api_check_result.get("explanation"),
                    "recommendation": api_check_result.get("recommendation"),
                    "reference": api_check_result.get("reference")
                }
            }
        all_results["_api_checks"] = {
            "node_name": "API Checks",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "checks": checks_dict
        }
        
        # Update overall status if API check failed
        if api_check_result["status"] == "FAIL":
            overall_status = "FAIL"
        elif api_check_result["status"] == "WARNING" and overall_status != "FAIL":
            overall_status = "WARNING"
    
    # Add Storage check result to all_results if it was run
    logger.debug(f"[Storage] Checking storage_check_result for merge: status={storage_check_result.get('status', 'UNKNOWN')}, details={storage_check_result.get('details', [])}")
    if storage_check_result["status"] != "NOTRUN" or storage_check_result.get("extra_checks"):
        logger.info(f"[Storage] Adding storage check results to all_results with status: {storage_check_result['status']}")
        # Add as a special "storage_checks" node in results
        all_results["_storage_checks"] = {
            "node_name": "Storage Device Checks",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "checks": {
                "storage_device_check": {
                    "status": storage_check_result["status"],
                    "details": storage_check_result.get("details", []),
                    "explanation": storage_check_result.get("explanation"),
                    "recommendation": storage_check_result.get("recommendation"),
                    "reference": storage_check_result.get("reference")
                }
            } if storage_check_result["status"] != "NOTRUN" else {}
        }
        _merge_extra_cluster_checks(all_results["_storage_checks"], storage_check_result)
        
        # Update overall status if Storage check failed
        _cluster_statuses = _cluster_check_statuses(storage_check_result)
        if "FAIL" in _cluster_statuses:
            overall_status = "FAIL"
        elif "WARNING" in _cluster_statuses and overall_status != "FAIL":
            overall_status = "WARNING"
    
    # Calculate timing info
    total_time = time.time() - process_start_time
    timing_info = {
        "total_time": total_time,
        "node_times": {}
    }
    
    # Generate the final report
    if all_results:
        generate_report(all_results, None, overall_status, timing_info, skipped_nodes_info)
    else:
        print(f"{FAIL} No results were collected from any nodes.")
    
    # Display debug mode warning AFTER the report if debug mode was enabled
    if debug_mode and successful_nodes:
        warning_message = f"\n{WARNING} Debug mode enabled: Temporary files were NOT removed from nodes."
        warning_message += f"\nTemporary files remain in {script_manager.base_dir} on each node for debugging purposes."
        print(warning_message)
    
    # Store debug information in results for main function to use later
    if debug_mode:
        all_results["_debug_info"] = debug_data
    
    return all_results

def print_section(title):
    """Print a section title with formatting"""
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

###############################################################
# API Check Helper Classes (Module Level)
###############################################################

# Manual verification steps for when API checks fail
MANUAL_VERIFICATION_STEPS = """
Steps to manually confirm ND is not encountering Telemetry Inband EPG issue:
1. Navigate to https://<nd ip>
2. Click "Admin Console" in the top pane and navigate to "Insights"
3. Click Manage > Fabrics
4. Identify any Fabrics with Type "ACI"
5. Click the 3 dots and select "Edit"
6. Confirm the dropdown under "In-Band EPG" is populated

If the dropdown is populated with text, the setup is not encountering the issue.
If the dropdown is blank, engage Cisco TAC for assistance in remediation (reference: CSCws23607).
"""

NXAPI_CERT_VERIFY_MANUAL_STEPS = """
Steps to manually verify NXAPI certificate verify state:
1. Log in to the ND UI at https://<nd ip>
2. Navigate to Fabric Controller: Admin -> Cert Mgmt -> CA Certificates
3. Check the "NXAPI Certificate Verification" toggle at the top of the page

If the toggle is ON (enabled), disable it before proceeding with upgrade.
If the toggle is OFF (disabled), no action is needed.
"""

class APICheckResult:
    """
    Lightweight result helper for API checks in main script.
    Provides standardized result management for API-based validation checks.
    """
    @staticmethod
    def set_pass(check_name, message):
        """Create a PASS result"""
        return {
            "status": "PASS",
            "details": [message],
            "explanation": None,
            "recommendation": None,
            "reference": None
        }
    
    @staticmethod
    def set_fail(check_name, message, explanation=None, recommendation=None, reference=None):
        """Create a FAIL result"""
        return {
            "status": "FAIL",
            "details": [message],
            "explanation": explanation,
            "recommendation": recommendation,
            "reference": reference
        }
    
    @staticmethod
    def set_warning(check_name, message, explanation=None, recommendation=None, reference=None):
        """Create a WARNING result"""
        return {
            "status": "WARNING",
            "details": [message],
            "explanation": explanation,
            "recommendation": recommendation,
            "reference": reference
        }

def get_version_tuple(version_string):
    """
    Parse version string into (major, minor, patch, suffix) tuple.
    Handles build suffixes like 'e', 'f', 'm', etc.
    
    Args:
        version_string: Version string like "3.2.1e" or "3.2.2m"
    
    Returns:
        tuple: (major, minor, patch, suffix) where major/minor/patch are integers and suffix is string
               Examples: "3.2.2m" -> (3, 2, 2, 'm')
                        "3.2.1" -> (3, 2, 1, '')
    """
    try:
        # Split by dots first
        parts = version_string.split('.')
        major = int(parts[0]) if len(parts) > 0 else 0
        minor = int(parts[1]) if len(parts) > 1 else 0
        
        # For patch, extract both numeric part and alphabetic suffix
        patch = 0
        suffix = ''
        if len(parts) > 2:
            patch_str = parts[2]
            # Split into numeric and alphabetic parts
            patch_numeric = ''.join(c for c in patch_str if c.isdigit())
            patch_suffix = ''.join(c for c in patch_str if c.isalpha())
            patch = int(patch_numeric) if patch_numeric else 0
            suffix = patch_suffix
            
        return (major, minor, patch, suffix)
    except (ValueError, IndexError):
        return (0, 0, 0, '')

###############################################################
# API Client Infrastructure
###############################################################

class NDAPIClient:
    """
    Reusable API client for Nexus Dashboard management interface.
    
    Handles authentication, token management, and HTTP requests with Python 2/3 compatibility.
    Designed to be used by multiple API-based validation checks.
    
    Security: Password is stored as private attribute and never logged or printed.
    """
    
    def __init__(self, nd_ip, username, password, domain="DefaultAuth"):
        """
        Initialize API client with connection parameters.
        
        Args:
            nd_ip: Nexus Dashboard management IP address
            username: Username for API authentication (typically 'admin')
            password: Password for API authentication (stored securely, never logged)
            domain: Login domain for ND API authentication (default: 'DefaultAuth')
        """
        self.nd_ip = nd_ip
        self.username = username
        self._password = password  # Private - never log or print
        self.domain = domain
        self._token = None  # Bearer token obtained after authentication
        self.logger = logging.getLogger(__name__)
        
        # Set up Python 2/3 compatibility for HTTP requests
        try:
            # Python 3
            import urllib.request
            import urllib.error
            import ssl
            self.urllib_request = urllib.request
            self.urllib_error = urllib.error
            self.ssl = ssl
            self.python3 = True
        except ImportError:
            # Python 2
            import urllib2
            import ssl
            self.urllib_request = urllib2
            self.urllib_error = urllib2
            self.ssl = ssl
            self.python3 = False
        
        # Create SSL context that doesn't verify certificates (ND uses self-signed certs)
        self.ssl_context = self.ssl.create_default_context()
        self.ssl_context.check_hostname = False
        self.ssl_context.verify_mode = self.ssl.CERT_NONE

        # Build opener that bypasses any system proxy (https_proxy / HTTPS_PROXY env vars).
        # ND is a directly reachable management appliance — routing HTTPS through a proxy
        # causes urllib's CONNECT tunnel + custom SSL context to hang on Python 3.10/Linux.
        # ProxyHandler({}) with an empty dict suppresses all proxy routing for this opener.
        if self.python3:
            self.opener = self.urllib_request.build_opener(
                self.urllib_request.HTTPSHandler(context=self.ssl_context),
                self.urllib_request.ProxyHandler({})  # bypass any system proxy for ND
            )
        else:
            self.opener = self.urllib_request.build_opener(
                self.urllib_request.HTTPSHandler()
            )
    
    def authenticate(self):
        """
        Authenticate to ND API and obtain bearer token.
        
        Returns:
            tuple: (success: bool, error_type: str, error_message: str)
                   error_type can be: 'AUTH_FAILURE', 'CONNECTION_FAILURE', 'TIMEOUT', 'UNKNOWN', or None if success
        """
        login_url = f"https://{bracket_ipv6(self.nd_ip)}/login"
        login_data = json.dumps({
            "userName": self.username,
            "userPasswd": self._password,  # Never log this
            "domain": self.domain
        })
        
        # Log authentication attempt without password
        self.logger.info(f"[API] Authenticating to ND API at {login_url} as {self.username} (domain: {self.domain})")
        
        try:
            data_bytes = login_data.encode('utf-8') if self.python3 else login_data
            login_req = self.urllib_request.Request(
                login_url,
                data=data_bytes,
                headers={'Content-Type': 'application/json'}
            )
            login_response = self.opener.open(login_req, timeout=30)
            raw = login_response.read()
            login_result = json.loads(raw.decode('utf-8') if self.python3 else raw)
            
            # Extract and store bearer token
            self._token = login_result.get('token')
            if not self._token:
                error_msg = "No token received from ND API authentication"
                self.logger.error(f"[API] {error_msg}")
                return False, 'AUTH_FAILURE', error_msg
            
            self.logger.info("[API] Successfully authenticated to ND API")
            return True, None, None
            
        except self.urllib_error.HTTPError as e:
            # HTTP errors indicate the connection succeeded but authentication failed.
            # Read the response body for a more specific error message from ND
            # (e.g. "Invalid Login Domain" vs "Invalid Username/Password, or Account is locked").
            detail = ""
            err_body_raw = ""
            try:
                err_body_raw = e.read().decode('utf-8', errors='replace') if self.python3 else e.read()
                err_json = json.loads(err_body_raw)
                detail = err_json.get("error", "")
            except Exception:
                pass
            error_msg = f"HTTP {e.code}: {detail}" if detail else f"HTTP {e.code}: {e.reason}"
            if e.code in [401, 403]:
                self.logger.error(f"[API] Authentication failed (invalid credentials): {error_msg}")
                return False, 'AUTH_FAILURE', error_msg
            else:
                self.logger.error(f"[API] HTTP error during authentication: {error_msg}")
                return False, 'HTTP_ERROR', error_msg
                
        except self.urllib_error.URLError as e:
            # URLError indicates connection-level failure (port closed, network unreachable, DNS failure, etc.)
            error_msg = str(e.reason) if hasattr(e, 'reason') else str(e)
            self.logger.error(f"[API] Connection failed to {self.nd_ip}:443: {error_msg}")
            return False, 'CONNECTION_FAILURE', error_msg
            
        except socket.timeout:
            error_msg = "Connection timeout"
            self.logger.error(f"[API] Timeout connecting to {self.nd_ip}:443")
            return False, 'TIMEOUT', error_msg
            
        except Exception as e:
            # Catch-all for any other unexpected errors
            error_msg = str(e)
            self.logger.error(f"[API] Unexpected authentication error: {error_msg}")
            return False, 'UNKNOWN', error_msg
    
    def get(self, endpoint, timeout=30, suppress_error_log=False):
        """
        Make authenticated GET request to ND API.
        
        Args:
            endpoint: API endpoint path (e.g., '/sedgeapi/v1/cisco-nir/api/api/v1/ndsites')
            timeout: Request timeout in seconds (default: 30)
            suppress_error_log: If True, log error to debug only (not console) - for optional endpoints
        
        Returns:
            dict/list: Parsed JSON response from API
        
        Raises:
            RuntimeError: If not authenticated
            Exception: If request fails
        """
        if not self._token:
            raise RuntimeError("Not authenticated - call authenticate() first")
        
        url = f"https://{bracket_ipv6(self.nd_ip)}{endpoint}"
        self.logger.debug(f"[API] GET {endpoint}")
        
        try:
            req = self.urllib_request.Request(
                url,
                headers={'Authorization': f'Bearer {self._token}'}
            )
            response = self.opener.open(req, timeout=timeout)
            raw = response.read()
            data = json.loads(raw.decode('utf-8') if self.python3 else raw)
            
            self.logger.debug(f"[API] GET {endpoint} succeeded")
            return data
            
        except Exception as e:
            if suppress_error_log:
                self.logger.debug(f"[API] GET {endpoint} failed: {str(e)}")
            else:
                self.logger.error(f"[API] GET {endpoint} failed: {str(e)}")
            raise
    
    def post(self, endpoint, data, timeout=30):
        """
        Make authenticated POST request to ND API.
        
        Args:
            endpoint: API endpoint path
            data: Data to send (will be JSON-encoded)
            timeout: Request timeout in seconds (default: 30)
        
        Returns:
            dict/list: Parsed JSON response from API
        
        Raises:
            RuntimeError: If not authenticated
            Exception: If request fails
        """
        if not self._token:
            raise RuntimeError("Not authenticated - call authenticate() first")
        
        url = f"https://{bracket_ipv6(self.nd_ip)}{endpoint}"
        self.logger.debug(f"[API] POST {endpoint}")
        
        post_data = json.dumps(data)
        
        try:
            data_bytes = post_data.encode('utf-8') if self.python3 else post_data
            req = self.urllib_request.Request(
                url,
                data=data_bytes,
                headers={
                    'Authorization': f'Bearer {self._token}',
                    'Content-Type': 'application/json'
                }
            )
            response = self.opener.open(req, timeout=timeout)
            raw = response.read()
            result = json.loads(raw.decode('utf-8') if self.python3 else raw)
            
            self.logger.debug(f"[API] POST {endpoint} succeeded")
            return result
            
        except Exception as e:
            self.logger.error(f"[API] POST {endpoint} failed: {str(e)}")
            raise
    
    def is_authenticated(self):
        """Check if client is currently authenticated"""
        return self._token is not None

def check_telemetry_inband_epg(api_client, version):
    """
    API-based check for blank Inband EPG DN on ACI sites with INBAND connection type (CSCws23607)
    
    Due to a software defect when re-registering an ACI fabric in NDI, the Inband EPG can
    become blank. This state will cause Nexus Dashboard upgrade to fail.
    
    This check uses the NDAPIClient infrastructure to:
    1. Check if SAN Controller is enabled (check doesn't apply to SAN persona)
    2. Call ndsites API to get all ACI sites (siteType = "Aci")
    3. Call telemetry fabric API to get connection type for each site
    4. For sites with connectionType = "INBAND", verify inbandEpgDN is not blank
    
    Only applies to ND version 3.2.x
    
    Args:
        api_client: Authenticated NDAPIClient instance
        version: ND version string (e.g., "3.2.1e")
    
    Returns:
        dict: Check result with status, details, explanation, recommendation, reference
    
    Reference: CSCws23607
    """
    logger = logging.getLogger(__name__)
    check_name = "telemetry_inband_epg"

    # Check version applicability - only applies to 3.2.x (not 3.1.x or 4.0+)
    # 4.2.x and later address the root cause; check is not applicable
    major, minor, patch, suffix = get_version_tuple(version)
    if major != 3 or minor != 2:
        return APICheckResult.set_pass(
            check_name,
            f"ND version {version} is not 3.2.x, check not applicable"
        )
    
    # Example of suffix-based filtering (if needed in future):
    # if suffix and suffix < 'm':  # Only run on builds 'm' and later
    #     return APICheckResult.set_pass(
    #         "telemetry_inband_epg",
    #         f"ND version {version} build suffix '{suffix}' < 'm', check not applicable"
    #     )
    
    # Version is 3.2.x - proceed with API check
    logger.info(f"[API] ND version {version} is 3.2.x - running Telemetry Inband EPG API check")
    
    try:
        # Verify API client is authenticated
        if not api_client.is_authenticated():
            logger.warning("[API] API client is not authenticated")
            return APICheckResult.set_warning(
                check_name,
                "API client not authenticated",
                explanation="Could not authenticate to ND management interface",
                recommendation=MANUAL_VERIFICATION_STEPS,
                reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
            )
        
        # Step 1: Check if SAN Controller is enabled (check doesn't apply to SAN persona)
        logger.info("[API] Checking SAN Controller status")
        try:
            # Use suppress_error_log=True since NDFC may not be installed (404 is expected)
            features_data = api_client.get('/appcenter/cisco/ndfc/api/v1/fm/features', suppress_error_log=True)
            
            # Check if SAN feature exists and is enabled
            if isinstance(features_data, dict) and "data" in features_data:
                features = features_data.get("data", {}).get("features", {})
                san_feature = features.get("san", {})
                san_admin_state = san_feature.get("admin_state", "")
                
                logger.debug(f"[API] SAN Controller admin_state: '{san_admin_state}'")
                
                if san_admin_state == "enabled":
                    logger.info("[API] SAN Controller is enabled - check does not apply to SAN persona")
                    return APICheckResult.set_pass(
                        check_name,
                        "Check doesn't apply to SAN persona"
                    )
                else:
                    logger.info(f"[API] SAN Controller is {san_admin_state} - proceeding with check")
        except Exception as e:
            # If we can't determine SAN status, log warning but continue with the check
            logger.warning(f"[API] Could not determine SAN Controller status: {str(e)}. Proceeding with check.")
        
        # Step 2: Get ndsites data
        logger.info("[API] Fetching ndsites data")
        ndsites_fetch_failed = False
        try:
            # Use suppress_error_log=True since NDI may not be installed (404 is expected)
            ndsites_data = api_client.get('/sedgeapi/v1/cisco-nir/api/api/v1/ndsites?siteStatus=ONLINE&excludeNodeDetails=true', suppress_error_log=True)
        except Exception as e:
            # A 404 means the NDI/Insights feature is not installed on this cluster,
            # so there are no ACI sites with telemetry to check.
            err_code = getattr(e, 'code', None)
            if err_code == 404:
                logger.info("[API] NDI ndsites API returned 404 - Insights not enabled, no sites to check")
                return APICheckResult.set_pass(
                    check_name,
                    "Insights (NDI) feature is not enabled on this cluster (HTTP 404) - no sites to check"
                )
            logger.warning(f"NDI API failure: {str(e)}. Proceeding with check.")
            ndsites_data = None  # so Step 5 can safely check isinstance(ndsites_data, list)
            ndsites_fetch_failed = True

        # Step 3: Get fabric telemetry config
        logger.info("[API] Fetching fabric telemetry config")
        try:
            fabric_data = api_client.get('/sedgeapi/v1/cisco-nir/api/api/telemetry/v2/config/fabric?insightsGroupName=default', suppress_error_log=True)
        except Exception as e:
            logger.warning(f"NDI API failure: {str(e)}. Proceeding with check.")
            fabric_data = None  # so Step 4 can safely check isinstance(fabric_data, dict)

        # Step 4: Build mapping of site names to connection types
        fabric_sites = {}
        if isinstance(fabric_data, dict) and "value" in fabric_data and "data" in fabric_data["value"]:
            for site in fabric_data["value"]["data"]:
                site_name = site.get("name")
                connection_type = site.get("connectionType", "")
                if site_name:
                    fabric_sites[site_name] = connection_type
        
        # Step 5: Check ACI sites for blank inbandEpgDN when connectionType is INBAND
        problematic_sites = []
        aci_sites_found = []
        
        if isinstance(ndsites_data, list):
            for site in ndsites_data:
                site_type = site.get("siteType", "")
                site_name = site.get("name", "Unknown")
                
                # Only check ACI sites
                if site_type == "Aci":
                    # Get inbandEpgDN from aci section
                    aci_section = site.get("aci", {})
                    inband_epg_dn = aci_section.get("inbandEpgDN", "")
                    
                    # Check if this site has INBAND connection type in fabric config
                    connection_type = fabric_sites.get(site_name, "")
                    
                    # Track that we found an ACI site
                    aci_sites_found.append(site_name)
                    
                    # Log details for debugging
                    logger.debug(f"[API] ACI site '{site_name}': connectionType={connection_type}, inbandEpgDN='{inband_epg_dn}'")
                    
                    # Only flag as problematic if connectionType is INBAND and inbandEpgDN is blank
                    if connection_type == "INBAND" and not inband_epg_dn:
                        problematic_sites.append(site_name)
                        logger.warning(f"[API] Site '{site_name}' has INBAND connection but blank inbandEpgDN")
        
        # Step 6: Return results
        if problematic_sites:
            return APICheckResult.set_fail(
                check_name,
                f"Inband EPG is blank for ACI NDI site(s): {', '.join(problematic_sites)}",
                explanation="Due to a software defect when re-registering an ACI fabric in NDI, the Inband EPG can become blank.\n  This state will cause Nexus Dashboard upgrade to fail.",
                recommendation="Contact Cisco TAC for assistance in remediating the issue prior to upgrade.",
                reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
            )
        elif ndsites_fetch_failed:
            logger.warning("[API] Could not retrieve ndsites data - cannot confirm no ACI sites exist")
            return APICheckResult.set_warning(
                check_name,
                "Could not retrieve site data from ND API to complete check (API timeout or error)",
                explanation="Could not complete API-based validation due to an API error or timeout",
                recommendation=MANUAL_VERIFICATION_STEPS,
                reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
            )
        elif not aci_sites_found:
            logger.info("[API] No ACI sites to check")
            return APICheckResult.set_pass(
                check_name,
                "No ACI sites to check"
            )
        else:
            logger.info("[API] All ACI sites with INBAND connection have valid inbandEpgDN")
            return APICheckResult.set_pass(
                check_name,
                "All ACI sites validated successfully"
            )
    
    except Exception as e:
        logger.debug(f"[API] Error during Telemetry Inband EPG API check: {str(e)}", exc_info=True)
        return APICheckResult.set_warning(
            check_name,
            f"Error during API check: {str(e)}",
            explanation="Could not complete API-based validation",
            recommendation=MANUAL_VERIFICATION_STEPS,
            reference="http://bst.cloudapps.cisco.com/bugsearch/bug/CSCws23607"
        )


def check_nxapi_cert_verify_state(api_client, version):
    """
    API-based check for NXAPI certificate verify state.

    Performs a GET to /appcenter/cisco/ndfc/api/v1/sim/cert/nxapi/certVerifyState.
    Response is JSON: {"enable": true} or {"enable": false}.
    enable=true -> PASS, enable=false -> FAIL.

    Only applies to ND version 3.2.x (same as check_telemetry_inband_epg).

    Args:
        api_client: Authenticated NDAPIClient instance
        version: ND version string (e.g., "3.2.1e")

    Returns:
        dict: Check result with status, details, explanation, recommendation, reference
    """
    logger = logging.getLogger(__name__)
    check_name = "nxapi_cert_verify_state"
    url_path = "/appcenter/cisco/ndfc/api/v1/sim/cert/nxapi/certVerifyState"

    try:
        # Check version applicability - only applies to 3.2.x (not 3.1.x or 4.0+)
        if not version:
            return APICheckResult.set_warning(
                check_name,
                "ND version not available for API check",
                recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
            )
        major, minor, patch, suffix = get_version_tuple(version)
        if major != 3 or minor != 2:
            return APICheckResult.set_pass(
                check_name,
                f"ND version {version} != 3.2, check not applicable"
            )

        logger.info(f"[API] ND version {version} is 3.2.x - running NXAPI cert verify state API check")

        if not api_client.is_authenticated():
            logger.warning("[API] API client is not authenticated")
            return APICheckResult.set_warning(
                check_name,
                "API client not authenticated",
                explanation="Could not authenticate to ND management interface",
                recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
            )

        logger.info(f"[API] Running NXAPI cert verify state check: GET {url_path}")
        try:
            data = api_client.get(url_path, suppress_error_log=True)
        except Exception as fetch_err:
            # A 404 means the NDFC feature is not installed on this cluster,
            # so the cert verify state check is not applicable.
            err_code = getattr(fetch_err, 'code', None)
            if err_code == 404:
                logger.info("[API] NDFC cert verify API returned 404 - NDFC not enabled, check not applicable")
                return APICheckResult.set_pass(
                    check_name,
                    "NDFC feature is not enabled on this cluster (HTTP 404) - check not applicable"
                )
            raise  # Re-raise any other error to the outer handler

        if not isinstance(data, dict):
            logger.warning(f"[API] Unexpected response type: {type(data)}")
            return APICheckResult.set_warning(
                check_name,
                f"Unexpected API response format (expected JSON object)",
                explanation="Response was not a JSON object",
                recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
            )

        enable = data.get("enable")
        if enable is True:
            logger.info("[API] NXAPI cert verify state: enable=true -> PASS")
            return APICheckResult.set_fail(
                check_name,
                "NXAPI certificate verify state is enabled",
                explanation="The NXAPI certificate verification is turned on. It should be disabled before upgrade from 3.2.2 is started.",
                recommendation="Disable NXAPI certificate verification via the ND/NDFC UI [Fabric Controller: Admin->Cert Mgmt -> CA Certificates [Disable NXAPI Certificate verification toggle on the top]]or API before upgrade."
            )
        if enable is False:
            logger.warning("[API] NXAPI cert verify state: enable=false -> FAIL")
            return APICheckResult.set_pass(
                check_name,
                "NXAPI certificate verify state is disabled, upgrade validation is successful"
            )

        logger.warning(f"[API] Response missing or invalid 'enable' field: {data}")
        return APICheckResult.set_warning(
            check_name,
            f"API response missing or invalid 'enable' field: {data!r}",
            explanation="Expected {\"enable\": true} or {\"enable\": false}",
            recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
        )

    except Exception as e:
        logger.debug(f"[API] Error during NXAPI cert verify state check: {str(e)}", exc_info=True)
        return APICheckResult.set_warning(
            check_name,
            f"Error during API check: {str(e)}",
            explanation="Could not complete API-based validation",
            recommendation=NXAPI_CERT_VERIFY_MANUAL_STEPS
        )


NDFC_FABRICS_PATH = "/appcenter/cisco/ndfc/api/v1/lan-fabric/rest/control/fabrics"
NDFC_MSD_ASSOCIATIONS_PATH = "/appcenter/cisco/ndfc/api/v1/lan-fabric/rest/control/fabrics/msd/fabric-associations"
NDFC_FABRIC_NETWORKS_PATH = "/appcenter/cisco/ndfc/api/v1/lan-fabric/rest/top-down/fabrics/{0}/networks"
NDFC_L4L7_SERVICE_FUNCTIONS_PATH = "/appcenter/cisco/ndfc/api/v1/l4l7-service/fabrics/{0}/service-functions"
NDFC_ELASTIC_SERVICE_NODES_PATH = "/appcenter/cisco/ndfc/api/v1/elastic-service/service-nodes"
NDFC_ELASTIC_PEERINGS_PATH = "/appcenter/cisco/ndfc/api/v1/elastic-service/fabrics/{0}/service-nodes/{1}/peerings?exclude-detail=true"
L4L7_DUPLICATE_REFERENCE = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwu17530"
L4L7_DUPLICATE_MANUAL_STEPS = (
    "For each VXLAN fabric, list the L4-L7 service functions and verify that no functionName appears "
    "more than once in the fabric or across the member fabrics of one MSD, and that every service "
    "network of a service function is in the service function's VRF:\n"
    "  GET /appcenter/cisco/ndfc/api/v1/l4l7-service/fabrics/<fabric>/service-functions"
)


def _l4l7_route_peering_collisions(get, quote, check_name):
    """Predict CSCwu17530 on NDFC 12.1.x/12.2.1 (ND 3.0/3.1), before the service function migration.

    The 3.2.2 migration names each service function after its route peering:
    the first 31 characters of the peering name, or, when the same peering name
    exists more than once, the first 31 characters of
    "<first 25 characters of the name>_<service node name>". Peerings that map
    to the same service function name collide, and all but one are dropped.
    """
    try:
        nodes = get(NDFC_ELASTIC_SERVICE_NODES_PATH)
    except Exception as fetch_err:
        if getattr(fetch_err, 'code', None) in (400, 404):
            return APICheckResult.set_pass(
                check_name,
                "NDFC L4-L7 service API is not available on this release - check not applicable"
            )
        raise
    if not isinstance(nodes, list):
        return APICheckResult.set_warning(
            check_name, "Unexpected NDFC service node list response format (expected JSON list)",
            explanation="Route peerings could not be read", recommendation=L4L7_DUPLICATE_MANUAL_STEPS)

    peerings = []
    unchecked = []
    for node in nodes:
        if not isinstance(node, dict) or not node.get("name") or not node.get("fabricName"):
            continue
        path = NDFC_ELASTIC_PEERINGS_PATH.format(quote(node["fabricName"], safe=''), quote(node["name"], safe=''))
        try:
            listed = get(path)
        except Exception as fetch_err:
            unchecked.append(f"service node {node['name']} ({fetch_err})")
            continue
        for peering in listed if isinstance(listed, list) else []:
            if isinstance(peering, dict) and peering.get("peeringName"):
                peerings.append((peering["peeringName"], peering.get("serviceNodeName") or node["name"]))

    name_counts = {}
    for name, _ in peerings:
        name_counts[name] = name_counts.get(name, 0) + 1
    groups = {}
    for name, node_name in peerings:
        if name_counts[name] > 1:
            function_name = f"{name[:25]}_{node_name}"[:31]
        else:
            function_name = name[:31]
        groups.setdefault(function_name, []).append(f"{name} (service node {node_name})")
    findings = [
        f"Route peerings {', '.join(sorted(members))} all map to service function name '{function_name}'"
        for function_name, members in sorted(groups.items()) if len(members) > 1
    ]

    if findings:
        result = APICheckResult.set_fail(
            check_name,
            findings[0],
            explanation=(
                "Upgrading to ND 3.2.2 or later converts each L4-L7 route peering into a service function named "
                "after the first 31 characters of the peering name (CSCwu17530). The listed route peerings map "
                "to the same name, so all but one are dropped or merged and lose service insertion and routes."
            ),
            recommendation=(
                "Do not upgrade. Contact Cisco TAC referencing CSCwu17530 to resolve the colliding route "
                "peerings before upgrading."
            ),
            reference=L4L7_DUPLICATE_REFERENCE
        )
        result["details"] = findings + [f"Not checked: {entry}" for entry in unchecked]
        return result
    if unchecked:
        result = APICheckResult.set_warning(
            check_name, f"Not checked: {unchecked[0]}",
            explanation="Some NDFC route peerings could not be read", recommendation=L4L7_DUPLICATE_MANUAL_STEPS)
        result["details"] = [f"Not checked: {entry}" for entry in unchecked]
        return result
    return APICheckResult.set_pass(
        check_name,
        f"No colliding L4-L7 route peering names found ({len(peerings)} route peering(s))"
    )


def check_l4l7_service_function_duplicates(api_client, version=None):
    """
    API-based check for corrupted NDFC L4-L7 service functions (CSCwu17530).

    Route peerings whose names collide after truncation (created on ND 3.0.x) are
    merged into one service function when NDFC migrates to the 12.2.2+ model, and
    the corruption is carried across later upgrades. Lists each fabric's service
    functions and fails on any of:
      A. the same functionName more than once within one fabric;
      B. the same functionName in two member fabrics of one MSD (12.3.1+ scope);
      C. a service function with service networks outside its own VRF(s), which
         NDFC rejects on create/update, so only merged peerings produce it.
    On NDFC 12.1.x/12.2.1 (no service function API), route peerings whose names
    would collide in the migration are reported instead.
    A 404 means NDFC or the L4-L7 service is absent; a 400 means the fabric type
    has no L4-L7 support.
    """
    from urllib.parse import quote

    logger = logging.getLogger(__name__)
    check_name = "l4l7_service_function_duplicates"

    def _http_code(err):
        return getattr(err, 'code', None)

    def _get(path):
        # The ND gateway intermittently answers 500 "problem proxying the request"
        # (about 30% of calls on one lab), so retry 5xx with backoff.
        for delay in (1, 2, 4, None):
            try:
                return api_client.get(path, suppress_error_log=True, timeout=120)
            except Exception as err:
                code = _http_code(err)
                if delay is None or not (isinstance(code, int) and code >= 500):
                    raise
                time.sleep(delay)

    try:
        if not api_client.is_authenticated():
            return APICheckResult.set_warning(
                check_name,
                "API client not authenticated",
                explanation="Could not authenticate to ND management interface",
                recommendation=L4L7_DUPLICATE_MANUAL_STEPS
            )

        try:
            fabrics = _get(NDFC_FABRICS_PATH)
        except Exception as fetch_err:
            if _http_code(fetch_err) == 404:
                return APICheckResult.set_pass(
                    check_name,
                    "NDFC feature is not enabled on this cluster (HTTP 404) - check not applicable"
                )
            raise

        if not isinstance(fabrics, list):
            return APICheckResult.set_warning(
                check_name,
                "Unexpected NDFC fabric list response format (expected JSON list)",
                explanation="The NDFC fabric list could not be read, so L4-L7 service functions were not checked",
                recommendation=L4L7_DUPLICATE_MANUAL_STEPS
            )

        fabric_names = []
        for fabric in fabrics:
            if isinstance(fabric, dict):
                name = fabric.get("fabricName") or (fabric.get("nvPairs") or {}).get("FABRIC_NAME")
                if name and name not in fabric_names:
                    fabric_names.append(name)
        if not fabric_names:
            return APICheckResult.set_pass(check_name, "No NDFC fabrics found - check not applicable")

        findings = []
        unchecked = []
        owned = {}  # fabric -> list of service functions owned by that fabric
        for fabric_name in fabric_names:
            path = NDFC_L4L7_SERVICE_FUNCTIONS_PATH.format(quote(fabric_name, safe=''))
            try:
                functions = _get(path)
            except Exception as fetch_err:
                code = _http_code(fetch_err)
                if code == 400:
                    logger.debug(f"[API] L4-L7 service functions not supported for fabric {fabric_name} (HTTP 400)")
                    continue
                if code == 404:
                    # NDFC 12.1.x/12.2.1 (ND 3.0/3.1): no service functions yet; check the route peerings.
                    return _l4l7_route_peering_collisions(_get, quote, check_name)
                unchecked.append(f"{fabric_name} ({fetch_err})")
                continue
            if not isinstance(functions, list):
                unchecked.append(f"{fabric_name} (unexpected response format)")
                continue
            # An MSD listing (12.3.1+) also returns its members' functions; each
            # function is counted only in the listing of the fabric that owns it.
            owned[fabric_name] = [
                item for item in functions
                if isinstance(item, dict) and item.get("functionName")
                and item.get("fabricName", fabric_name) in (None, fabric_name)
            ]

        # A: duplicate names within one fabric
        for fabric_name, functions in owned.items():
            counts = {}
            for item in functions:
                counts[item["functionName"]] = counts.get(item["functionName"], 0) + 1
            for function_name, count in sorted(counts.items()):
                if count > 1:
                    findings.append(
                        f"Fabric {fabric_name}: service function '{function_name}' is listed {count} times"
                    )

        # B: the same name in two member fabrics of one MSD
        if len([f for f in owned if owned[f]]) > 1:
            parents = {}
            try:
                associations = _get(NDFC_MSD_ASSOCIATIONS_PATH)
                for entry in associations if isinstance(associations, list) else []:
                    if isinstance(entry, dict) and entry.get("fabricParent"):
                        parents[entry.get("fabricName")] = entry["fabricParent"]
            except Exception as fetch_err:
                unchecked.append(f"MSD membership ({fetch_err})")
            members = {}
            for fabric_name in owned:
                if fabric_name in parents:
                    members.setdefault(parents[fabric_name], []).append(fabric_name)
            for msd_name, member_fabrics in sorted(members.items()):
                seen = {}
                for fabric_name in member_fabrics:
                    for function_name in {item["functionName"] for item in owned[fabric_name]}:
                        seen.setdefault(function_name, []).append(fabric_name)
                for function_name, where in sorted(seen.items()):
                    if len(where) > 1:
                        findings.append(
                            f"MSD {msd_name}: service function '{function_name}' exists in member fabrics "
                            f"{', '.join(sorted(where))}"
                        )

        # C: service networks outside the service function's VRF(s)
        for fabric_name, functions in owned.items():
            if not functions:
                continue
            try:
                networks = _get(NDFC_FABRIC_NETWORKS_PATH.format(quote(fabric_name, safe='')))
            except Exception as fetch_err:
                unchecked.append(f"{fabric_name} networks ({fetch_err})")
                continue
            network_vrf = {
                n.get("networkName"): n.get("vrf") for n in networks if isinstance(n, dict)
            } if isinstance(networks, list) else {}
            for item in functions:
                allowed = {item.get("vrfName"), item.get("vrf2Name") or item.get("vrfName")}
                foreign = set()
                peerings = set()
                for cluster in item.get("clusterConnectivities") or []:
                    for arm in (cluster or {}).get("arms") or []:
                        vrf = network_vrf.get((arm or {}).get("serviceNetworkName"))
                        if vrf and vrf not in allowed:
                            foreign.add(vrf)
                            peerings.add(arm.get("serviceNetworkName"))
                if foreign:
                    clusters = len(item.get("clusterConnectivities") or [])
                    findings.append(
                        f"Fabric {fabric_name}: service function '{item['functionName']}' (VRF {item.get('vrfName')}) "
                        f"has {clusters} service node connections, including service networks from "
                        f"{len(foreign)} other VRF(s) ({', '.join(sorted(foreign))})"
                    )

        if findings:
            details = findings + [f"Not checked: {entry}" for entry in unchecked]
            result = APICheckResult.set_fail(
                check_name,
                details[0],
                explanation=(
                    "NDFC has corrupted L4-L7 service functions. Route peerings whose names collided "
                    "(created on ND 3.0.x, CSCwu17530) were merged or duplicated when NDFC moved to the "
                    "service function model, and the corruption is carried across upgrades. Service "
                    "insertion and routes for the affected peerings are dropped or misconfigured."
                ),
                recommendation=(
                    "Do not upgrade. Contact Cisco TAC referencing CSCwu17530 to correct the listed "
                    "L4-L7 service functions before upgrading."
                ),
                reference=L4L7_DUPLICATE_REFERENCE
            )
            result["details"] = details
            return result
        if unchecked:
            result = APICheckResult.set_warning(
                check_name,
                f"Not checked: {unchecked[0]}",
                explanation="Some NDFC L4-L7 data could not be read",
                recommendation=L4L7_DUPLICATE_MANUAL_STEPS
            )
            result["details"] = [f"Not checked: {entry}" for entry in unchecked]
            return result
        if not owned:
            return APICheckResult.set_pass(
                check_name, "No NDFC fabric supports L4-L7 services - check not applicable"
            )
        total = sum(len(functions) for functions in owned.values())
        return APICheckResult.set_pass(
            check_name,
            f"No duplicate or merged L4-L7 service functions found ({total} service function(s) in "
            f"{len(owned)} fabric(s))"
        )

    except Exception as e:
        logger.debug(f"[API] Error during L4-L7 service function check: {str(e)}", exc_info=True)
        return APICheckResult.set_warning(
            check_name,
            f"Error during API check: {str(e)}",
            explanation="Could not complete L4-L7 service function validation",
            recommendation=L4L7_DUPLICATE_MANUAL_STEPS
        )


NDFC_EPL_CONFIGURED_PATH = "/appcenter/cisco/ndfc/api/v1/epl/epl/configured"
ND_MANAGE_FABRICS_PATH = "/api/v1/manage/fabrics"
NDFC_SERVER_PROPERTIES_PATH = "/appcenter/cisco/ndfc/api/v1/admin/server-properties"
EPL_RETENTION_TARGET_DAYS = 7
EPL_RETENTION_DEFAULT_DAYS = 60
EPL_RETENTION_REFERENCE = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwy29853"
EPL_RETENTION_RECOMMENDATION = (
    "Set \"Endpoint Locator History Data Retention in Days\" to 7 under Admin > System Settings > "
    "Fabric Management. The setting is visible only with advanced TAC settings enabled; contact Cisco TAC "
    "if assistance is needed."
)


def _name_list(names, limit=5):
    """Join names, keeping report lines short on clusters with many fabrics."""
    names = list(names)
    if len(names) <= limit:
        return ", ".join(names)
    return f"{', '.join(names[:limit])} and {len(names) - limit} more"


def check_epl_retention(api_client, version=None):
    """
    API-based recommendation for Endpoint Locator data retention (CSCwy29853).

    Applies on ND 4.x when Endpoint Locator is enabled on any fabric and telemetry is
    enabled on any fabric (not necessarily the same one): OpenSearch can then stay
    yellow for a long time during node events. WARNING only when both are enabled and
    epl_data_days (default 60) is above 7; otherwise PASS.
    """
    logger = logging.getLogger(__name__)
    check_name = "epl_retention"
    epl_fabrics = []

    def _get(path):
        # The ND gateway intermittently answers 500 "problem proxying the request"; retry 5xx.
        for delay in (1, 2, 4, None):
            try:
                return api_client.get(path, suppress_error_log=True, timeout=60)
            except Exception as err:
                code = getattr(err, 'code', None)
                if delay is None or not (isinstance(code, int) and code >= 500):
                    raise
                time.sleep(delay)

    try:
        if version:
            major = get_version_tuple(version)[0]
            if major and major < 4:
                return APICheckResult.set_pass(
                    check_name, f"ND version {version} is not 4.x, check not applicable")

        if not api_client.is_authenticated():
            return APICheckResult.set_pass(
                check_name, "API client not authenticated - Endpoint Locator retention not verified")

        try:
            configured = _get(NDFC_EPL_CONFIGURED_PATH)
        except Exception as fetch_err:
            if getattr(fetch_err, 'code', None) == 404:
                return APICheckResult.set_pass(
                    check_name, "NDFC feature is not enabled on this cluster (HTTP 404) - check not applicable")
            raise
        entries = configured.get("data") if isinstance(configured, dict) else None
        if not isinstance(entries, list):
            return APICheckResult.set_pass(
                check_name, "Endpoint Locator status could not be read - Endpoint Locator retention not verified")
        epl_fabrics = sorted({e.get("fabricName") for e in entries if isinstance(e, dict) and e.get("fabricName")})
        if not epl_fabrics:
            return APICheckResult.set_pass(check_name, "Endpoint Locator is not enabled - check not applicable")

        fabrics = _get(ND_MANAGE_FABRICS_PATH)
        fabric_list = fabrics.get("fabrics") if isinstance(fabrics, dict) else None
        if not isinstance(fabric_list, list):
            raise ValueError("unexpected fabric list response")
        telemetry_fabrics = sorted({f.get("name") for f in fabric_list
                                    if isinstance(f, dict) and f.get("name") and f.get("telemetryCollection") is True})
        if not telemetry_fabrics:
            return APICheckResult.set_pass(
                check_name,
                f"Endpoint Locator is enabled on {_name_list(epl_fabrics)} but telemetry is not enabled on any "
                f"fabric - check not applicable")

        days = None
        properties = _get(NDFC_SERVER_PROPERTIES_PATH)
        for prop in properties if isinstance(properties, list) else []:
            if isinstance(prop, dict) and prop.get("name") == "epl_data_days":
                value = str(prop.get("value") or "").strip()
                days = int(value) if value.isdigit() else EPL_RETENTION_DEFAULT_DAYS
        if days is not None and days <= EPL_RETENTION_TARGET_DAYS:
            return APICheckResult.set_pass(
                check_name, f"Endpoint Locator history data retention is {days} day(s)")

        retention = f"{days} days" if days is not None else "unknown"
        result = APICheckResult.set_warning(
            check_name,
            f"Endpoint Locator is enabled on {_name_list(epl_fabrics)}",
            explanation=(
                "With Endpoint Locator and telemetry both enabled (on any fabrics), OpenSearch can stay in "
                "yellow state for a long time during node events such as upgrade reboots (CSCwy29853)."
            ),
            recommendation=EPL_RETENTION_RECOMMENDATION,
            reference=EPL_RETENTION_REFERENCE
        )
        result["details"] = [
            f"Endpoint Locator is enabled on {_name_list(epl_fabrics)}",
            f"Telemetry is enabled on {_name_list(telemetry_fabrics)}",
            f"Endpoint Locator history data retention is {retention} (recommended: {EPL_RETENTION_TARGET_DAYS})",
        ]
        return result

    except Exception as e:
        logger.debug(f"[API] Error during Endpoint Locator retention check: {str(e)}", exc_info=True)
        if not epl_fabrics:
            return APICheckResult.set_pass(check_name, f"Endpoint Locator retention not verified: {str(e)}")
        return APICheckResult.set_warning(
            check_name,
            f"Endpoint Locator is enabled on {_name_list(epl_fabrics)}, but telemetry or retention could not be "
            f"read: {str(e)}",
            explanation="Could not complete the Endpoint Locator retention check (CSCwy29853)",
            recommendation="Verify whether telemetry is enabled on any fabric. If it is, " + EPL_RETENTION_RECOMMENDATION,
            reference=EPL_RETENTION_REFERENCE
        )


ND_EMAIL_SETTINGS_PATH = "/api/v1/infra/settings/general/email"
SMTP_HOST_REFERENCE = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwv05468"
_RFC1123_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _valid_smtp_host(host):
    """True for an IPv4/IPv6 address or an RFC 1123 hostname."""
    import ipaddress

    host = host or ""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host[:-1].split(".") if host.endswith(".") else host.split(".")
    return 0 < len(host) <= 253 and all(_RFC1123_LABEL.match(label) for label in labels)


def check_smtp_host(api_client, version=None):
    """
    API-based check for SMTP email servers with an invalid host (CSCwv05468).

    The ND 4.3.1+ upgrade validation (PreUpdateValidate) fails when any SMTP email
    server has an empty host or a host that is not an RFC 1123 hostname or IP address.
    Clusters imported or upgraded from DCNM/NDFC get an entry named
    smtp_server_callhome copied from the NDFC call-home settings.
    """
    logger = logging.getLogger(__name__)
    check_name = "smtp_host"

    def _get(path):
        # The ND gateway intermittently answers 500 "problem proxying the request"; retry 5xx.
        for delay in (1, 2, 4, None):
            try:
                return api_client.get(path, suppress_error_log=True, timeout=60)
            except Exception as err:
                code = getattr(err, 'code', None)
                if delay is None or not (isinstance(code, int) and code >= 500):
                    raise
                time.sleep(delay)

    try:
        if version:
            major = get_version_tuple(version)[0]
            if major and major < 4:
                return APICheckResult.set_pass(
                    check_name, f"ND version {version} is not 4.x, check not applicable")
        if not api_client.is_authenticated():
            return APICheckResult.set_warning(
                check_name, "API client not authenticated - SMTP email servers not verified",
                explanation="Could not authenticate to ND management interface",
                recommendation="Verify every SMTP email server under Admin > System Settings > General > Email has a valid hostname or IP address.")
        try:
            settings = _get(ND_EMAIL_SETTINGS_PATH)
        except Exception as fetch_err:
            if getattr(fetch_err, 'code', None) == 404:
                return APICheckResult.set_pass(
                    check_name, "ND email settings API not available on this release - check not applicable")
            raise
        servers = settings.get("emails") if isinstance(settings, dict) else None
        if not isinstance(servers, list):
            raise ValueError("unexpected email settings response")

        invalid = []
        smtp_count = 0
        for server in servers:
            if not isinstance(server, dict) or str(server.get("emailServerType") or "SMTP").upper() != "SMTP":
                continue
            smtp_count += 1
            host = server.get("smtpHost")
            if not isinstance(host, str) or not _valid_smtp_host(host):
                shown = "empty" if not host else repr(host)
                invalid.append(f"SMTP email server '{server.get('name')}' has an invalid host ({shown})")

        if invalid:
            result = APICheckResult.set_fail(
                check_name,
                invalid[0],
                explanation=(
                    "The ND 4.3.1 and later upgrade validation fails with \"SMTP email server(s) missing a valid "
                    "hostname\" when an SMTP email server host is empty or is not a valid hostname or IP address "
                    "(CSCwv05468). Clusters imported or upgraded from DCNM/NDFC carry the NDFC call-home SMTP "
                    "host as 'smtp_server_callhome'."
                ),
                recommendation=(
                    "Before upgrading, edit or delete the listed email server under Admin > System Settings > "
                    "General > Email so that its SMTP host is a valid hostname or IP address."
                ),
                reference=SMTP_HOST_REFERENCE
            )
            result["details"] = invalid
            return result
        if not smtp_count:
            return APICheckResult.set_pass(check_name, "No SMTP email servers configured")
        return APICheckResult.set_pass(
            check_name, f"All {smtp_count} SMTP email server(s) have a valid host")

    except Exception as e:
        logger.debug(f"[API] Error during SMTP host check: {str(e)}", exc_info=True)
        return APICheckResult.set_warning(
            check_name,
            f"Error during API check: {str(e)}",
            explanation="Could not read the ND email server settings",
            recommendation="Verify every SMTP email server under Admin > System Settings > General > Email has a valid hostname or IP address.",
            reference=SMTP_HOST_REFERENCE
        )


# Reserved keyword prefixes that can block tenant uplift during upgrade (CSCwt87466)
RESERVED_TENANT_PREFIXES = ("default", "all", "none", "null", "mgmt")

# ND 3.2 statically selects the services deployed on the cluster. Only a
# confirmed running mode is used as negative Orchestrator evidence; an unknown
# value preserves the tenant-API fallback.
ND32_NON_ORCHESTRATION_DEPLOYMENT_MODES = frozenset((
    "ndfc",
    "ndi",
    "ndfc-ndi",
))
ND32_ORCHESTRATION_DEPLOYMENT_MODES = frozenset(("ndo", "ndo-ndi"))


def _nd32_orchestration_deployment_state(deployment_mode):
    """Return ``(state, normalized_mode)`` for an ND 3.2 deployment mode.

    ``state`` is ``enabled`` or ``disabled`` only for a recognized ND 3.2
    service-set value, and ``unknown`` for missing or unrecognized values.
    """
    if not isinstance(deployment_mode, str):
        return "unknown", None

    normalized_mode = deployment_mode.strip().lower()
    if not normalized_mode:
        return "unknown", None
    if normalized_mode in ND32_ORCHESTRATION_DEPLOYMENT_MODES:
        return "enabled", normalized_mode
    if normalized_mode in ND32_NON_ORCHESTRATION_DEPLOYMENT_MODES:
        return "disabled", normalized_mode
    return "unknown", normalized_mode


def _reserved_tenant_mode_shortcut(version, deployment_mode):
    """Return a PASS result when ND 3.2 mode proves NDO is not deployed."""
    if not version:
        return None

    major, minor, patch, suffix = get_version_tuple(version)
    if not (major == 3 and minor == 2):
        return None

    state, normalized_mode = _nd32_orchestration_deployment_state(deployment_mode)
    if state != "disabled":
        return None

    return APICheckResult.set_pass(
        "reserved_tenant_names",
        f"ND 3.2 deployment mode '{normalized_mode}' does not include Orchestrator "
        "- reserved tenant name check not applicable"
    )


def _summarize_orchestration_clusters(data):
    """
    Return aggregate ND 4.1 Orchestration state from /api/v1/infra/clusters.

    A structurally valid cluster list is authoritative for this check:
    Orchestration applies when at least one APIC cluster reports
    spec.aci.orchestration.status=enabled.  The summary intentionally excludes
    cluster names and other customer-specific data.

    Returns:
        dict: Aggregate counts for a valid response.
        None: The response shape is not sufficient to determine applicability.
    """
    if isinstance(data, list):
        clusters = data
    elif isinstance(data, dict) and isinstance(data.get("clusters"), list):
        clusters = data["clusters"]
    else:
        return None

    apic_count = 0
    enabled_count = 0
    for cluster in clusters:
        if not isinstance(cluster, dict):
            return None

        spec = cluster.get("spec")
        if not isinstance(spec, dict):
            return None

        aci = spec.get("aci")
        if aci is None:
            continue
        if not isinstance(aci, dict):
            return None

        apic_count += 1
        orchestration = aci.get("orchestration")
        status = orchestration.get("status") if isinstance(orchestration, dict) else None
        if isinstance(status, str) and status.strip().lower() == "enabled":
            enabled_count += 1

    return {
        "cluster_count": len(clusters),
        "apic_cluster_count": apic_count,
        "orchestration_enabled_count": enabled_count
    }


def check_reserved_tenant_names(api_client, version, deployment_mode=None):
    """
    API-based check for tenant names that start with reserved keyword prefixes (CSCwt87466).

    During upgrade/uplift from ND 3.2.x or 4.1.x to 4.2, tenant uplift can fail because
    ND tenant-name validation blocks tenant names that begin with certain reserved keywords,
    even when the full tenant name is otherwise valid (e.g. "All_Schema_test" blocked
    because it starts with "All").

    This check queries the MSO tenant API and flags any tenant whose name starts with one
    of the reserved prefixes (case-insensitive).

    Only applies to ND versions 3.2.x and 4.1.x.

    Args:
        api_client: Authenticated NDAPIClient instance
        version: ND version string (e.g., "3.2.1e")
        deployment_mode: Running mode from ``acs system-config``. Used only on
            ND 3.2, where the mode is the authoritative static service set.

    Returns:
        dict: Check result with status, details, explanation, recommendation, reference

    Reference: CSCwt87466
    """
    logger = logging.getLogger(__name__)
    check_name = "reserved_tenant_names"

    try:
        # Check version applicability - only applies to 3.2.x and 4.1.x
        if not version:
            return APICheckResult.set_warning(
                check_name,
                "ND version not available for API check",
                recommendation="Verify ND version and run check manually if needed."
            )

        major, minor, patch, suffix = get_version_tuple(version)
        if not ((major == 3 and minor == 2) or (major == 4 and minor == 1)):
            return APICheckResult.set_pass(
                check_name,
                f"ND version {version} is not 3.2.x or 4.1.x, check not applicable"
            )

        logger.info(f"[API] ND version {version} is applicable - running reserved tenant name check")

        mode_shortcut = _reserved_tenant_mode_shortcut(version, deployment_mode)
        if mode_shortcut is not None:
            logger.info(f"[API] {mode_shortcut['details'][0]}")
            return mode_shortcut

        if not api_client.is_authenticated():
            logger.warning("[API] API client is not authenticated")
            return APICheckResult.set_warning(
                check_name,
                "API client not authenticated",
                explanation="Could not authenticate to ND management interface",
                recommendation="Verify admin credentials and API accessibility."
            )

        # In unified ND 4.1, Orchestration is an ACI-only feature and the Infra
        # cluster API is authoritative for its per-fabric enabled state.  Do not
        # apply this shortcut to ND 3.2, whose legacy NDO service could manage
        # NDFC fabrics independently of this ACI-specific response.
        orchestration_summary = None
        if major == 4 and minor == 1:
            try:
                logger.info("[API] Determining Orchestration applicability from /api/v1/infra/clusters")
                infra_data = api_client.get("/api/v1/infra/clusters", suppress_error_log=True)
                orchestration_summary = _summarize_orchestration_clusters(infra_data)
            except Exception as infra_err:
                logger.info(
                    "[API] Could not determine Orchestration applicability from the Infra API "
                    f"({str(infra_err)}); falling back to the tenant API"
                )
        else:
            mode_state, normalized_mode = _nd32_orchestration_deployment_state(deployment_mode)
            if mode_state == "enabled":
                logger.info(
                    f"[API] ND 3.2 deployment mode '{normalized_mode}' includes Orchestrator"
                )
            elif normalized_mode:
                logger.warning(
                    f"[API] ND 3.2 deployment mode '{normalized_mode}' is not recognized; "
                    "falling back to the tenant API"
                )
            else:
                logger.warning(
                    "[API] ND 3.2 deployment mode is unavailable; falling back to the tenant API"
                )
            logger.info(
                "[API] ND 3.2 uses the tenant API directly because the ND 4.1 "
                "ACI Orchestration feature-state shortcut is not applicable"
            )

        if major == 4 and minor == 1:
            if orchestration_summary is None:
                logger.warning(
                    "[API] Infra API response did not establish Orchestration applicability; "
                    "falling back to the tenant API"
                )
            elif orchestration_summary["orchestration_enabled_count"] == 0:
                cluster_count = orchestration_summary["cluster_count"]
                apic_count = orchestration_summary["apic_cluster_count"]
                logger.info(
                    "[API] No APIC fabric has Orchestration enabled "
                    f"({apic_count} APIC, {cluster_count} total) - check not applicable"
                )
                return APICheckResult.set_pass(
                    check_name,
                    "No APIC fabric has Orchestration enabled "
                    f"({apic_count} APIC fabric(s), {cluster_count} total cluster(s) reported) "
                    "- reserved tenant name check not applicable"
                )
            else:
                logger.info(
                    "[API] Infra API reported "
                    f"{orchestration_summary['orchestration_enabled_count']} APIC fabric(s) "
                    "with Orchestration enabled"
                )

        # Fetch tenants only when Orchestration is enabled, the ND 4.1 Infra API
        # could not establish applicability, or this is an ND 3.2 deployment.
        # HTTP errors alone never imply that Orchestration is disabled.
        logger.info("[API] Fetching tenants from /mso/api/v1/tenants")
        try:
            data = api_client.get("/mso/api/v1/tenants", suppress_error_log=True)
        except Exception as fetch_err:
            err_code = getattr(fetch_err, 'code', None)
            if err_code is not None:
                failure = f"HTTP {err_code}"
            else:
                failure = str(fetch_err)
            logger.warning(f"[API] Could not query the MSO tenant API: {failure}")
            if major == 3 and minor == 2:
                mode_state, normalized_mode = _nd32_orchestration_deployment_state(deployment_mode)
                if mode_state == "enabled":
                    fetch_explanation = (
                        f"ND 3.2 deployment mode '{normalized_mode}' includes Orchestrator, "
                        f"but the tenant endpoint returned {failure}."
                    )
                elif normalized_mode:
                    fetch_explanation = (
                        f"ND 3.2 deployment mode '{normalized_mode}' is not recognized, and "
                        f"the tenant endpoint returned {failure}; Orchestrator applicability "
                        "could not be established."
                    )
                else:
                    fetch_explanation = (
                        "The ND 3.2 deployment mode was unavailable and the tenant endpoint "
                        f"returned {failure}; Orchestrator applicability could not be established."
                    )
            else:
                fetch_explanation = (
                    "The Infra API did not report Orchestration as disabled, and an "
                    "HTTP error from the tenant endpoint does not establish feature state."
                )
            return APICheckResult.set_warning(
                check_name,
                f"Could not retrieve Orchestration tenants ({failure})",
                explanation=fetch_explanation,
                recommendation=(
                    "Verify Orchestration service health and API accessibility, then "
                    "check tenant names manually before upgrade."
                )
            )

        if not isinstance(data, dict) or not isinstance(data.get("tenants"), list):
            logger.warning("[API] Tenant API returned an unexpected response format")
            return APICheckResult.set_warning(
                check_name,
                "Unexpected tenant API response format (expected a JSON object containing a tenants list)",
                explanation="Could not safely determine the configured Orchestration tenant names.",
                recommendation="Verify the Orchestration API response and check tenant names manually before upgrade."
            )

        tenants = data["tenants"]
        logger.info(f"[API] Retrieved {len(tenants)} tenant(s)")

        # Check each tenant name against reserved prefixes
        flagged = []
        for tenant in tenants:
            if not isinstance(tenant, dict) or not isinstance(tenant.get("name"), str):
                logger.warning("[API] Tenant API returned an invalid tenant object")
                return APICheckResult.set_warning(
                    check_name,
                    "Tenant API returned an invalid tenant object",
                    explanation="Could not safely determine every configured Orchestration tenant name.",
                    recommendation="Verify the Orchestration API response and check tenant names manually before upgrade."
                )

            name = tenant["name"]
            name_lower = name.lower()
            for prefix in RESERVED_TENANT_PREFIXES:
                if name_lower.startswith(prefix):
                    flagged.append({
                        "name": name,
                        "id": tenant.get("id", ""),
                        "matched_prefix": prefix
                    })
                    break

        if flagged:
            details_lines = [
                f"Found {len(flagged)} tenant(s) with reserved keyword prefix that will block uplift during upgrade:"
            ]
            for t in flagged:
                details_lines.append(f"  - Tenant '{t['name']}' matches reserved prefix '{t['matched_prefix']}' (ID: {t['id']})")

            logger.info(f"[API] Reserved tenant name check FAILED: {len(flagged)} tenant(s) flagged")
            return APICheckResult.set_fail(
                check_name,
                "\n".join(details_lines),
                explanation=(
                    "Tenant uplift during upgrade can fail when existing tenant names begin with "
                    "reserved keyword prefixes (case-insensitive). The reserved prefixes checked are: "
                    + ", ".join(RESERVED_TENANT_PREFIXES)
                ),
                recommendation="Contact Cisco TAC before proceeding with the upgrade to address the flagged tenant names.",
                reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwt87466"
            )

        logger.info("[API] Reserved tenant name check PASSED: no tenants with reserved prefixes found")
        return APICheckResult.set_pass(
            check_name,
            f"No tenants with reserved keyword prefixes found ({len(tenants)} tenant(s) checked)"
        )

    except Exception as e:
        logger.debug(f"[API] Error during reserved tenant name check: {str(e)}", exc_info=True)
        return APICheckResult.set_warning(
            check_name,
            f"Error during API check: {str(e)}",
            explanation="Could not complete reserved tenant name validation",
            recommendation="Verify API connectivity and check tenant names manually before upgrade."
        )


def _aggregate_report_checks(all_results):
    # Define the specific order of checks
    check_order = [
        "techsupport",
        "version_check",
        "node_status", 
        "ping_check",
        "subnet_check",
        "persistent_ip_check",
        "disk_space",
        "storage_device_check",  # Storage check - cluster-level (after disk_space)
        "pod_status", 
        "dcnm_lic_check",
        "system_health",
        "telemetry_inband_epg_check",  # API check - cluster-level (after system_health)
        "nxapi_cert_verify_state_check",  # API check - cluster-level (after telemetry)
        "l4l7_service_function_duplicates_check",  # API check - cluster-level (NDFC, CSCwu17530)
        "epl_retention_check",  # API check - cluster-level (NDFC Endpoint Locator, CSCwy29853)
        "smtp_host_check",  # API check - cluster-level (ND email settings, CSCwv05468)
        "nxos_discovery_service",
        "backup_failure_check",
        "nameserver_duplicate_check",
        "legacy_ndi_elasticsearch_check",
        "ntp_auth_check",
        "certificate_check",
        "iso_check",
        "lvm_pvs_check",
        "thindatalv_check",
        "atom0_nvme_check",
        "atom0_vg_check",
        "cdb_secure_volume_check",
        "interface_statsdb_check",  # SSH check - cluster-level (NDI OpenSearch, CSCww39053)
        "vnd_app_large_check"
    ]
    
    # Organize by check type instead of by node
    all_checks = {}
    for node_name, node_results in all_results.items():
        # Skip special _api_checks, _storage_checks, and _debug_info entries in main processing
        if node_name.startswith("_"):
            continue
            
        for check_name, check_result in node_results["checks"].items():
            if check_name not in all_checks:
                all_checks[check_name] = {
                    "status": "PASS",
                    "nodes": {},
                    "explanation": None,
                    "recommendation": None,
                    "reference": None
                }
            
            # Update overall check status
            if check_result["status"] == "FAIL":
                all_checks[check_name]["status"] = "FAIL"
            elif check_result["status"] == "WARNING" and all_checks[check_name]["status"] != "FAIL":
                all_checks[check_name]["status"] = "WARNING"
                
            # Store node's result for this check
            all_checks[check_name]["nodes"][node_name] = check_result
            
            # Extract explanation, recommendation, and reference if present in details
            if "details" in check_result and check_result["details"]:
                for detail in check_result["details"]:
                    if detail.strip().startswith("\n  Explanation:"):
                        all_checks[check_name]["explanation"] = detail
                    elif detail.strip().startswith("\n  Recommendation:"):
                        all_checks[check_name]["recommendation"] = detail
                    elif detail.strip().startswith("\n  Reference:"):
                        all_checks[check_name]["reference"] = detail
            
            # ALSO check for explanation and recommendation at the top level
            # This handles our modified checks that store these at the top level
            # Only update explanation/recommendation if this node's status is FAIL, or if no explanation exists yet
            should_update_explanation = (
                check_result["status"] == "FAIL" or 
                all_checks[check_name]["explanation"] is None
            )
            
            if "explanation" in check_result and check_result["explanation"] and should_update_explanation:
                explanation_text = f"\n  Explanation:\n  {check_result['explanation']}"
                all_checks[check_name]["explanation"] = explanation_text
                
            if "recommendation" in check_result and check_result["recommendation"] and should_update_explanation:
                recommendation_text = f"\n  Recommendation:\n  {check_result['recommendation']}"
                all_checks[check_name]["recommendation"] = recommendation_text
                
            if "reference" in check_result and check_result["reference"] and should_update_explanation:
                reference_text = f"\n  Reference:\n  {check_result['reference']}"
                all_checks[check_name]["reference"] = reference_text
    
    # Handle API checks separately (cluster-level, not node-specific)
    if "_api_checks" in all_results:
        api_results = all_results["_api_checks"]
        for check_name, check_result in api_results["checks"].items():
            if check_name not in all_checks:
                all_checks[check_name] = {
                    "status": check_result["status"],
                    "nodes": {},  # Empty for API checks
                    "explanation": None,
                    "recommendation": None,
                    "reference": None
                }
            
            # Store as cluster-level check (no specific node)
            all_checks[check_name]["nodes"]["API Check"] = check_result
            
            # Extract top-level explanation, recommendation, and reference
            if check_result.get("explanation"):
                all_checks[check_name]["explanation"] = f"\n  Explanation:\n  {check_result['explanation']}"
            if check_result.get("recommendation"):
                all_checks[check_name]["recommendation"] = f"\n  Recommendation:\n  {check_result['recommendation']}"
            if check_result.get("reference"):
                all_checks[check_name]["reference"] = f"\n  Reference:\n  {check_result['reference']}"
    
    # Handle Storage Device checks separately (cluster-level, similar to API checks)
    if "_storage_checks" in all_results:
        storage_results = all_results["_storage_checks"]
        for check_name, check_result in storage_results["checks"].items():
            if check_name not in all_checks:
                all_checks[check_name] = {
                    "status": check_result["status"],
                    "nodes": {},  # Empty for storage checks
                    "explanation": None,
                    "recommendation": None,
                    "reference": None
                }
            
            # Store as cluster-level check (no specific node)
            all_checks[check_name]["nodes"][check_result.get("label", "Storage Check")] = check_result
            
            # Extract top-level explanation, recommendation, and reference
            if check_result.get("explanation"):
                all_checks[check_name]["explanation"] = f"\n  Explanation:\n  {check_result['explanation']}"
            if check_result.get("recommendation"):
                all_checks[check_name]["recommendation"] = f"\n  Recommendation:\n  {check_result['recommendation']}"
            if check_result.get("reference"):
                all_checks[check_name]["reference"] = f"\n  Reference:\n  {check_result['reference']}"
    
    # Order the checks according to our defined sequence
    ordered_checks = []
    
    # First add checks in our defined order
    for check in check_order:
        if check in all_checks:
            ordered_checks.append(check)
    
    # Then add any checks not in our predefined list (if any)
    for check in all_checks:
        if check not in ordered_checks:
            ordered_checks.append(check)
    
    return all_checks, ordered_checks


def generate_report(all_results, version, overall_status, timing_info=None, skipped_nodes_info=None, ndo=None, results_dir=None):
    """Generate a final report based on aggregated results with clear check-by-check output"""
    if _NDO_CONTEXT and ndo is None:
        _NDO_CONTEXT.report_args = (all_results, version, overall_status, timing_info, skipped_nodes_info)
        return
    print_section("NDO PRE-UPGRADE VALIDATION REPORT (offline)" if ndo is not None and ndo.get("mode") == "offline" else "NEXUS DASHBOARD + NDO PRE-UPGRADE VALIDATION REPORT" if ndo is not None else "Pre-upgrade Validation Report")
    
    # Use MultipleFileManager to handle all file resources
    with MultipleFileManager() as file_manager:
        # Create output directory
        results_dir = results_dir or os.path.join(os.getcwd(), "final-results")
        os.makedirs(results_dir, exist_ok=True)
        
        # Open the summary report file
        summary_file = file_manager.open(os.path.join(results_dir, "validation_summary.txt"), 'w')
        
        # Open the detailed report JSON file
        details_file = file_manager.open(os.path.join(results_dir, "validation_details.json"), 'w')
        
        # Write header to summary file
        summary_file.write(("NDO PRE-UPGRADE VALIDATION REPORT (offline)" if ndo is not None and ndo.get("mode") == "offline" else "NEXUS DASHBOARD + NDO PRE-UPGRADE VALIDATION REPORT" if ndo is not None else "NEXUS DASHBOARD PRE-UPGRADE VALIDATION REPORT") + "\n")
        summary_file.write("="*50 + "\n\n")
        
        # Display timing information if available
        if timing_info:
            total_time = timing_info.get("total_time", 0)
            total_minutes = int(total_time // 60)
            total_seconds = int(total_time % 60)
            timing_message = f"Total validation time: {total_minutes} min {total_seconds} sec"
            print(timing_message)
            summary_file.write(timing_message + "\n")
            
            # Calculate node times
            node_times = timing_info.get("node_times", {})
            if node_times:
                print("\nProcessing time per node:")
                summary_file.write("Processing time per node:\n")
                for node_name, node_time in node_times.items():
                    node_minutes = int(node_time // 60)
                    node_seconds = int(node_time % 60)
                    node_timing = f"  {node_name}: {node_minutes} min {node_seconds} sec\n"
                    print(node_timing, end="")
                    summary_file.write(node_timing)
                
                summary_file.write("\n")  # Add blank line
        
        if version:
            version_info = f"Nexus Dashboard Version: {version}\n"
            print(version_info, end="")
            summary_file.write(version_info)
            
        timestamp = ("Report generated on: " + datetime.now(_NDO_ADDON._ndo_ndo_integration__timezone.utc).strftime('%Y-%m-%d %H:%M UTC') + "\n\n") if ndo is not None else f"Report generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        print(timestamp, end="")
        summary_file.write(timestamp)
        
        if ndo is not None:
            for line in _NDO_ADDON._ndo_unified__header(ndo):
                print(line)
                summary_file.write(line + "\n")

        # Add skipped nodes section if there were any
        if skipped_nodes_info and skipped_nodes_info.get('disk_space_issues'):
            disk_space_issues = skipped_nodes_info['disk_space_issues']
            skipped_header = f"⚠️  NODES SKIPPED DUE TO DISK SPACE ISSUES\n"
            skipped_separator = "="*50 + "\n\n"
            
            print(skipped_header, end="")
            print(skipped_separator, end="")
            summary_file.write(skipped_header)
            summary_file.write(skipped_separator)
            
            for issue in disk_space_issues:
                node = issue['node']
                directories = issue['directories']
                
                node_info = f"Node: {node['name']} ({node['ip']})\n"
                print(node_info, end="")
                summary_file.write(node_info)
                
                if directories:
                    dirs_header = "Directories over 80% usage:\n"
                    print(dirs_header, end="")
                    summary_file.write(dirs_header)
                    
                    for mount_point, usage_pct in directories:
                        dir_info = f"  • {mount_point}: {usage_pct:.0f}% full\n"
                        print(dir_info, end="")
                        summary_file.write(dir_info)
                else:
                    error_info = f"  • {issue['error']}\n"
                    print(error_info, end="")
                    summary_file.write(error_info)
                
                if directories:
                    recommendation = f"Recommendation: Contact TAC to help clear these directories before\n"
                else:
                    recommendation = f"Recommendation: Verify the node is reachable and responsive before\n"
                recommendation += f"                rerunning the script against {node['name']}\n\n"
                print(recommendation, end="")
                summary_file.write(recommendation)
            
            print("")  # Add blank line
            summary_file.write("\n")
        
        # Add skipped nodes section for large log files if there were any
        if skipped_nodes_info and skipped_nodes_info.get('large_log_files'):
            large_log_issues = skipped_nodes_info['large_log_files']
            skipped_header = f"⚠️  NODES SKIPPED DUE TO LARGE EVENTMONITORING LOG FILES\n"
            skipped_separator = "="*50 + "\n\n"
            
            print(skipped_header, end="")
            print(skipped_separator, end="")
            summary_file.write(skipped_header)
            summary_file.write(skipped_separator)
            
            for issue in large_log_issues:
                node = issue['node']
                large_files = issue['large_files']
                
                node_info = f"Node: {node['name']} ({node['ip']})\n"
                print(node_info, end="")
                summary_file.write(node_info)
                
                if large_files:
                    files_header = "Large eventmonitoring log files (>= 1G):\n"
                    print(files_header, end="")
                    summary_file.write(files_header)
                    
                    for file_size in large_files:
                        file_info = f"  • {file_size}\n"
                        print(file_info, end="")
                        summary_file.write(file_info)
                else:
                    error_info = f"  • {issue['error']}\n"
                    print(error_info, end="")
                    summary_file.write(error_info)
                
                recommendation = f"Recommendation: Contact TAC to help resolve this issue before\n"
                recommendation += f"                collecting tech support on {node['name']}\n\n"
                print(recommendation, end="")
                summary_file.write(recommendation)
            
            print("")  # Add blank line
            summary_file.write("\n")
        
        # Define check order and display formatting
        PASS = "\033[1;32mPASS\033[0m"
        FAIL = "\033[1;31mFAIL\033[0m"
        WARNING = "\033[1;33mWARNING\033[0m"
        
        # For plain text report (no colors)
        PASS_TXT = "PASS"
        FAIL_TXT = "FAIL"
        WARNING_TXT = "WARNING"
        
        all_checks, ordered_checks = _aggregate_report_checks(all_results)
        ndo_rows = {}
        if ndo is not None:
            ndo_rows = _NDO_ADDON._ndo_unified__rows(ndo)
            for key, row in ndo_rows.items():
                all_checks[key] = row
                ordered_checks.append(key)

        # Write the detailed JSON data
        if ndo is None:
            json.dump(all_checks, details_file)
        else:
            payload = {key: value for key, value in all_checks.items() if key not in ndo_rows}
            ndo = dict(ndo)
            ndo['upgrade_route'] = _NDO_ADDON._ndo_unified__route(ndo)
            ndo['findings'] = [finding for row in ndo_rows.values() for finding in row.get('findings', [])]
            ndo['summary'] = {status.lower(): sum(row['status'] == status for row in all_checks.values()) for status in ('PASS', 'WARNING', 'FAIL')}
            ndo["checks"] = [dict(all_checks[key], number=ordered_checks.index(key) + 1) for key in ndo_rows]
            ndo["status"] = 'FAIL' if any(row['status'] == 'FAIL' for row in ndo_rows.values()) else 'WARNING' if any(row['status'] == 'WARNING' for row in ndo_rows.values()) else 'PASS'
            ndo["coverage"] = "incomplete" if any(row.get("coverage") == "incomplete" for row in ndo_rows.values()) else "complete"
            payload["ndo"] = _NDO_ADDON._ndo_unified__normalize(ndo)
            json.dump(payload, details_file)
            with file_manager.open(os.path.join(results_dir, "ndo-findings.txt"), "w") as findings_file:
                findings_file.write("\n".join(_NDO_ADDON._ndo_unified__finding_lines(ndo_rows, limit=None)) + "\n")
        
        # Display each check result
        ndo_block_ended_blank = False
        for i, check_name in enumerate(ordered_checks, 1):
            check_info = all_checks[check_name]
            check_status = check_info["status"]
            
            # Format check name for display
            display_name = check_info.get("name", {
                "thindatalv_check": "ThinDataLV Free Space Check",
                "cdb_secure_volume_check": "CDB Secure Volume Expansion Check",
                "interface_statsdb_check": "NDI Interface Stats Index Check",
                "dcnm_lic_check": "Dcnm Lic Readiness Check",
                "l4l7_service_function_duplicates_check": "L4-L7 Service Function Duplicates Check",
                "epl_retention_check": "Endpoint Locator Retention Check",
                "smtp_host_check": "SMTP Email Server Host Check",
            }.get(check_name, check_name.replace("_", " ").title()))
            
            # Determine the status indicator for console
            if check_status == "FAIL":
                status_indicator = f"{FAIL} - UPGRADE FAILURE!!"
                status_indicator_txt = f"{FAIL_TXT} - UPGRADE FAILURE!!"
            elif check_status == "WARNING":
                status_indicator = f"{WARNING} - ATTENTION REQUIRED"
                status_indicator_txt = f"{WARNING_TXT} - ATTENTION REQUIRED"
            else:
                status_indicator = PASS
                status_indicator_txt = PASS_TXT
            
            if check_info.get("coverage") == "incomplete" and check_status != "FAIL":
                status_indicator = f"{WARNING} - COULD NOT FULLY EVALUATE"
                status_indicator_txt = "WARNING - COULD NOT FULLY EVALUATE"

            # Display check header with right-aligned status for console
            console_line = f"[Check {i:2d}/{len(ordered_checks):2d}] {display_name}..."
            right_padding = 80 - len(display_name) - 15
            console_line += f"{' ' * right_padding}{status_indicator}"
            print(console_line)
            
            # Write to summary file (without color codes)
            summary_line = f"[Check {i:2d}/{len(ordered_checks):2d}] {display_name}..."
            summary_line += f"{' ' * right_padding}{status_indicator_txt}\n"
            summary_file.write(summary_line)
            
            ndo_block_ended_blank = False
            if ndo is not None and check_name in ndo_rows:
                ndo_lines = _NDO_ADDON._ndo_unified__row_lines(check_info, limit=5)
                for line in ndo_lines:
                    print(line)
                    summary_file.write(line + "\n")
                if ndo_lines and not (check_status != "PASS" and check_info["nodes"]):
                    print("")
                    summary_file.write("\n")
                    ndo_block_ended_blank = True

            # Only show details if check is not PASS
            if check_status != "PASS" and check_info["nodes"]:
                node_indent = "  "  # 2 spaces indent for Node column
                header_line = f"{node_indent}{'Node':<10} {'Status':<8} {'Details'}"
                separator_line = f"{node_indent}{'-'*10} {'-'*8} {'-'*50}"
                
                # Show table headers
                print(header_line)
                print(separator_line)
                summary_file.write(header_line + "\n")
                summary_file.write(separator_line + "\n")
                
                # Only print nodes with FAIL or WARNING status (filter out PASS nodes)
                for node_name, node_result in sorted(check_info["nodes"].items()):
                    status = node_result["status"]
                    
                    # Skip PASS nodes - only show affected nodes
                    if status == "PASS":
                        continue
                    
                    # Format status for console
                    if status == "FAIL":
                        status_str = FAIL
                        status_str_txt = FAIL_TXT
                    elif status == "WARNING":
                        status_str = WARNING
                        status_str_txt = WARNING_TXT
                    else:
                        # This shouldn't happen since we filtered PASS above
                        status_str = PASS
                        status_str_txt = PASS_TXT
                    
                    # Filter out the explanation, recommendation, and reference from node details
                    filtered_details = []
                    for detail in node_result.get("details", []):
                        if not (detail.strip().startswith("\n  Explanation:") or 
                               detail.strip().startswith("\n  Recommendation:") or
                               detail.strip().startswith("\n  Reference:")):
                            filtered_details.append(detail)
                    
                    # Display first detail line with properly aligned details
                    if filtered_details:
                        # Calculate padding needed for status column alignment
                        # Status column should be 8 chars wide (to fit "WARNING")
                        # ANSI codes don't count toward display width, so we need to pad based on actual text
                        if status == "FAIL":
                            status_padding = 4  # "FAIL" is 4 chars, need 4 more spaces to reach 8
                        elif status == "WARNING":
                            status_padding = 1  # "WARNING" is 7 chars, need 1 more space to reach 8
                        else:  # PASS (shouldn't happen)
                            status_padding = 4  # "PASS" is 4 chars, need 4 more spaces to reach 8
                        
                        # First line includes node name and status with proper padding
                        detail_line = f"{node_indent}{node_name:<10} {status_str}{' ' * status_padding} {filtered_details[0]}"
                        print(detail_line)
                        
                        # For text file (proper alignment without ANSI color codes)
                        summary_file.write(f"{node_indent}{node_name:<10} {status_str_txt:<8} {filtered_details[0]}\n")
                        
                        # Display additional detail lines with fixed alignment indent
                        for detail in filtered_details[1:]:
                            # For console: indent properly to align with Details column (2 + 10 + 1 + 8 + 1 = 22)
                            print(f"{node_indent}{' '*10} {' '*8} {detail}")
                            # For text file: use consistent alignment
                            summary_file.write(f"{node_indent}{' '*10} {' '*8} {detail}\n")
                    else:
                        # Calculate padding for no details case
                        if status == "FAIL":
                            status_padding = 4
                        elif status == "WARNING":
                            status_padding = 1
                        else:  # PASS (shouldn't happen)
                            status_padding = 4
                        
                        # For console
                        no_details = f"{node_indent}{node_name:<10} {status_str}{' ' * status_padding} No details available"
                        print(no_details)
                        # For text file
                        summary_file.write(f"{node_indent}{node_name:<10} {status_str_txt:<8} No details available\n")
                
                # Print the explanation, recommendation, and reference (with reduced spacing)
                if check_info["explanation"]:
                    print(f"{check_info['explanation']}")
                    summary_file.write(f"{check_info['explanation']}\n")
                    
                if check_info["recommendation"]:
                    print(f"{check_info['recommendation']}")
                    summary_file.write(f"{check_info['recommendation']}\n")
                    
                if check_info["reference"]:
                    print(f"{check_info['reference']}")
                    summary_file.write(f"{check_info['reference']}\n")
                
                print("")  # Add blank line after details
                summary_file.write("\n")  # Add blank line to summary
                ndo_block_ended_blank = True
        
        # Generate summary section
        if ndo is None:
            print("")  # First blank line after last check
            print("")  # Preserve default-mode spacing
        elif not ndo_block_ended_blank:
            print("")
        print("="*80)
        print("REPORT SUMMARY")
        print("="*80)
        print("")
        
        if ndo is None or not ndo_block_ended_blank:
            summary_file.write("\n")  # Extra blank line in summary file
        summary_file.write("="*80 + "\n")
        summary_file.write("REPORT SUMMARY\n")
        summary_file.write("="*80 + "\n")
        summary_file.write("\n")
        
        # Count statuses
        pass_count = sum(1 for check_info in all_checks.values() if check_info["status"] == "PASS")
        warning_count = sum(1 for check_info in all_checks.values() if check_info["status"] == "WARNING")
        fail_count = sum(1 for check_info in all_checks.values() if check_info["status"] == "FAIL")
        
        # Display counts with color coding (manually padded for alignment)
        print(f"{PASS}{' '*25}: {pass_count}")
        print(f"{WARNING} - ATTENTION REQUIRED : {warning_count}")
        print(f"{FAIL} - UPGRADE FAILURE!!{' '*5}: {fail_count}")
        
        # Write to summary file (without color codes, manually padded)
        summary_file.write(f"PASS{' '*25}: {pass_count}\n")
        summary_file.write(f"WARNING - ATTENTION REQUIRED : {warning_count}\n")
        summary_file.write(f"FAIL - UPGRADE FAILURE!!{' '*5}: {fail_count}\n")
        
        if ndo is not None:
            for line in _NDO_ADDON._ndo_unified__footer(all_checks, ordered_checks, ndo):
                print(line)
                summary_file.write(line + "\n")

        # Final success message about where results are stored
        print(f"\nDetailed results are available in {results_dir}/\n")
        summary_file.write(f"\nDetailed results are available in {results_dir}/\n")
    
    if _NDO_CONTEXT or ndo is not None:
        return  # Bundle after combined reports exist in NDO mode.

    # Create .tgz bundle (debug log is already in final-results/ via logging handler)
    import tarfile
    
    cwd = os.getcwd()
    
    # Create timestamped .tgz bundle
    timestamp = datetime.now().strftime('%Y-%m-%dT%H-%M-%S')
    tgz_filename = f"nd-preupgrade-validation-results_{timestamp}.tgz"
    tgz_path = os.path.join(cwd, tgz_filename)
    
    try:
        with tarfile.open(tgz_path, "w:gz") as tar:
            # Add the entire final-results directory
            tar.add(results_dir, arcname="final-results")
            # Include local tech support staging directory if it exists (4.1.x local mode)
            local_ts_dir = os.path.join(cwd, "nd-preupgrade-local-ts")
            if os.path.isdir(local_ts_dir):
                tar.add(local_ts_dir, arcname="nd-preupgrade-local-ts")
        
        print(f"Results Bundle: {os.path.abspath(tgz_path)}\n")
        logger.info(f"Created results bundle: {tgz_path}")
        
    except Exception as e:
        logger.error(f"Failed to create results bundle: {str(e)}")
        logger.exception("Detailed traceback for bundle creation failure:")
        print(f"Warning: Could not create results bundle: {str(e)}\n")

def _positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive integer")
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _controller_parser():
    parser = argparse.ArgumentParser(description="Nexus Dashboard Pre-upgrade Validation Script")
    parser.add_argument("--ndip", help="IP address or hostname of the Nexus Dashboard")
    parser.add_argument("-p", "--password", help="Password for rescue-user (deprecated: visible to other local users; prefer the prompt or the ND_RESCUE_PASSWORD environment variable)")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging to console and preserve temp files")
    parser.add_argument("--domain", default=None, help="Login domain for ND API authentication (default: DefaultAuth). Use if your ND is configured with a non-default login domain (e.g. LDAP, TACACS+).")
    parser.add_argument("--api-username", default=None, dest="api_username", help="Username for ND API authentication (default: admin). Use with --domain when the API account differs from 'admin'.")
    parser.add_argument("--api-password", default=None, dest="api_password", help="Password for ND API authentication (deprecated: visible to other local users; prefer the prompt or the ND_API_PASSWORD environment variable). Defaults to the rescue-user password if not specified.")
    parser.add_argument("-b", "--bash", action="store_true", help="Run in GitBash/Windows mode (no sshpass)")
    parser.add_argument("--diagnose", action="store_true", help="Run diagnostic tests only (check Python interpreters and worker script execution)")

    if "--ndo" in sys.argv[1:]:
        parser.add_argument("--ndo", action="store_true", help="Enable combined ND/NDO validation")
        parser.add_argument("--ndo-max-backup-bytes", type=_positive_int, default=10 * 1024**3, help="Largest NDO backup accepted, in bytes (default: 10 GiB)")
        parser.add_argument("--ndo-bundle-backup-max-bytes", type=_positive_int, default=1024**3, help="Largest NDO backup copied into the results bundle, in bytes (default: 1 GiB)")
        parser.add_argument("--ndo-all-defect-checks", action="store_true", help="Diagnostic: evaluate every NDO configuration check regardless of the detected release")
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument("--tech-support", "--techsupport", dest="tech_support",
                            help="Validate a local NDO backup or techsupport without connecting to ND")
        parser.add_argument("--source-release", help="Offline source release override, e.g. NDO 4.4.3")
        modes.add_argument("--extract-backup", metavar="PATH", help="Extract a backup from techsupport")
        modes.add_argument("--convert-backup", metavar="PATH", help="Convert a legacy MSO/NDO backup")
        modes.add_argument("--mongodump-to-json", metavar="ARCHIVE", help="Export a native mongodump archive to JSON")
        modes.add_argument("--check-backup", "--backup", metavar="PATH", help="Run the standalone NDO validation suite")
        modes.add_argument("--check-defects", metavar="PATH", help="Run standalone NDO configuration defect checks")
        parser.add_argument("--output-dir", help="Output directory for extraction, conversion or standalone checks")
        parser.add_argument("--name", help="Display name for a converted backup")
        parser.add_argument("--validation-only", action="store_true", help="Convert only to validation JSON")
        parser.add_argument("--run-ndo-checks", action="store_true", help="Run NDO checks after conversion")
        parser.add_argument("--max-input-bytes", type=_positive_int, help="--convert-backup: largest input accepted, in bytes")
        parser.add_argument("--max-expanded-bytes", type=_positive_int, help="--convert-backup: largest expanded data accepted, in bytes")
        parser.add_argument("--max-uncompressed-bytes", type=_positive_int, help="--check-backup/--check-defects: largest uncompressed backup accepted, in bytes")
        parser.add_argument("--json-mode", choices=("relaxed", "canonical"), help="--mongodump-to-json: MongoDB Extended JSON style (default: relaxed)")
        parser.add_argument("output_tar", nargs="?", help="Explicit mongodump JSON tar output path (original positional option)")


    return parser


INTERFACE_STATSDB_INDEX = "cisco_nir-interface_statsdb"
INTERFACE_STATSDB_LIMIT_BYTES = 50 * 1024 ** 3
INTERFACE_STATSDB_REFERENCE = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCww39053"
_SIZE_UNITS = {"b": 1, "kb": 1024, "mb": 1024 ** 2, "gb": 1024 ** 3, "tb": 1024 ** 4, "pb": 1024 ** 5}


def _opensearch_size_bytes(value):
    match = re.match(r"^([0-9.]+)([kmgtp]?b)$", (value or "").strip().lower())
    return float(match.group(1)) * _SIZE_UNITS[match.group(2)] if match else None


def _opensearch_indices_commands(version):
    """Return the rescue-user commands that list OpenSearch indices, preferred first.

    ND 4.3+ uses `acs opensearch`; ND 4.1 and 4.2 use `acs elasticsearch --name opensearch`.
    """
    commands = ["acs opensearch indices", "acs elasticsearch --name opensearch indices"]
    if version and get_version_tuple(version)[:2] < (4, 3):
        commands.reverse()
    return commands


def _interface_statsdb_recommendation(version):
    command = _opensearch_indices_commands(version)[0]
    return f"Run '{command} | grep -w {INTERFACE_STATSDB_INDEX}' as rescue-user and confirm pri.store.size is below 50 GB."


def evaluate_interface_statsdb(output, version=None):
    """Evaluate OpenSearch `indices` output for an oversized NDI interface stats index (CSCww39053).

    NDI writes APIC DOM statistics to cisco_nir-interface_statsdb with no purge, so the
    index grows until OpenSearch cannot initialize its shards within the upgrade timeout.
    The fixed releases delete it only after the upgrade, so it must be cleared before.
    """
    check = "interface_statsdb_check"
    if version:
        major, minor = get_version_tuple(version)[:2]
        if (major, minor) < (4, 1):
            return {"status": "PASS", "details": [f"ND version {version} is earlier than 4.1, check not applicable"]}
    lines = (output or "").splitlines()
    header = next((line.split() for line in lines if "index" in line.split() and "pri.store.size" in line.split()), None)
    if header is None:
        return {
            "status": "WARNING",
            "details": [f"Could not read the OpenSearch index list ('{_opensearch_indices_commands(version)[0]}')"],
            "explanation": "The size of the NDI interface statistics index could not be verified (CSCww39053).",
            "recommendation": _interface_statsdb_recommendation(version),
            "reference": INTERFACE_STATSDB_REFERENCE,
        }
    name_col, size_col = header.index("index"), header.index("pri.store.size")
    for line in lines:
        fields = line.split()
        if len(fields) > name_col and fields[name_col] == INTERFACE_STATSDB_INDEX:
            # A red index prints blank count and size columns.
            size = _opensearch_size_bytes(fields[size_col]) if len(fields) == len(header) else None
            if size is None:
                break
            detail = f"Index {INTERFACE_STATSDB_INDEX} primary size is {fields[size_col]}"
            if size > INTERFACE_STATSDB_LIMIT_BYTES:
                return {
                    "status": "FAIL",
                    "details": [detail + " (limit 50 GB)"],
                    "explanation": (
                        "NDI stores APIC DOM interface statistics in this unused index without a purge (CSCww39053). "
                        "Above 50 GB, OpenSearch can take too long to initialize its shards and the upgrade times out "
                        "and fails. Fixed releases delete the index only after the upgrade."
                    ),
                    "recommendation": "Do not start the upgrade. Contact Cisco TAC to clear the cisco_nir-interface_statsdb index before upgrading.",
                    "reference": INTERFACE_STATSDB_REFERENCE,
                }
            return {"status": "PASS", "details": [detail]}
    else:
        return {"status": "PASS", "details": [f"Index {INTERFACE_STATSDB_INDEX} not present"]}
    return {
        "status": "WARNING",
        "details": [f"Index {INTERFACE_STATSDB_INDEX} is present but its size is not available (index health: {fields[0]})"],
        "explanation": "OpenSearch did not report the size of the NDI interface statistics index (CSCww39053).",
        "recommendation": _interface_statsdb_recommendation(version),
        "reference": INTERFACE_STATSDB_REFERENCE,
    }


def check_interface_statsdb(node_manager, version):
    """List OpenSearch indices once on the connected node and evaluate the result."""
    if version:
        major, minor = get_version_tuple(version)[:2]
        if (major, minor) < (4, 1):
            return evaluate_interface_statsdb("", version)
    output = ""
    for command in _opensearch_indices_commands(version):
        try:
            process = _run_bounded(node_manager.build_ssh_command(node_manager.nd_ip, command), timeout=90)
            output = process.stdout.decode("utf-8", "replace")
        except Exception as e:
            logger.debug(f"[OpenSearch] {command} failed: {e}")
            output = ""
        if "pri.store.size" in output:
            break
    return evaluate_interface_statsdb(output, version)


def _extra_cluster_checks(storage_check_result):
    extra = storage_check_result.get("extra_checks")
    return extra if isinstance(extra, dict) else {}


def _cluster_check_statuses(storage_check_result):
    return [storage_check_result["status"]] + [r["status"] for r in _extra_cluster_checks(storage_check_result).values()]


def _merge_extra_cluster_checks(cluster_entry, storage_check_result):
    """Add one-time cluster checks run alongside the storage check (labeled 'Cluster')."""
    for name, result in _extra_cluster_checks(storage_check_result).items():
        cluster_entry["checks"][name] = dict(result, label="Cluster")


def _summarize_storage_results(storage_check_result, nodes_with_issues, nodes_unverified, nodes_healthy):
    """Set the Storage Device Check result: FAIL for disk issues, WARNING for nodes not verified."""
    if nodes_with_issues:
        # Build detailed error message
        error_details = []
        storage_outputs = {}  # Store full outputs by node name
        for item in nodes_with_issues:
            node_name = item["node"]["name"]
            error_msg = item["error"]
            storage_output = item.get("storage_output", "")
            error_details.append(f"{node_name}: {error_msg}")
            if storage_output:
                storage_outputs[node_name] = storage_output
        
        storage_check_result.update({
            "status": "FAIL",
            "details": error_details + nodes_unverified,
            "storage_outputs": storage_outputs,  # Store raw outputs for display
            "explanation": "One or more nodes have storage device issues that will prevent upgrade",
            "recommendation": "Resolve storage device issues before attempting upgrade. Contact TAC if assistance is needed.",
            "reference": None
        })
        logger.error(f"[Storage] Storage check FAILED: {len(nodes_with_issues)} node(s) with issues")
        logger.debug(f"[Storage] storage_check_result after FAIL update: {storage_check_result}")
    elif nodes_unverified:
        storage_check_result.update({
            "status": "WARNING",
            "details": nodes_unverified,
            "explanation": "The storage devices of one or more nodes could not be verified because the node did not respond",
            "recommendation": "Verify that the listed nodes are reachable and responsive, then rerun the script. Contact TAC if assistance is needed.",
            "reference": None
        })
        logger.warning(f"[Storage] Storage check WARNING: {len(nodes_unverified)} node(s) not verified")
    else:
        storage_check_result.update({
            "status": "PASS",
            "details": [f"All {len(nodes_healthy)} active node(s) have healthy storage devices"],
            "explanation": None,
            "recommendation": None,
            "reference": None
        })
        logger.info(f"[Storage] Storage check PASSED: All nodes healthy")


def main():
    """Main function for the ND validation script"""

    # Reject offline-only options before legacy environment probes as well.
    if "--ndo" not in sys.argv[1:] and any(
            token.split("=", 1)[0] in ("--tech-support", "--techsupport", "--source-release")
            for token in sys.argv[1:]):
        _controller_parser().parse_args()

    # Offline dispatch precedes logging, environment probes, credentials and SSH.
    if "--ndo" in sys.argv[1:]:
        parser = _controller_parser()
        args = parser.parse_args()
        if sys.version_info < (3, 8):
            print("--ndo requires Python 3.8 or newer", file=sys.stderr)
            return 1
        try:
            addon = _load_ndo_addon()
        except (ImportError, OSError, RuntimeError) as error:
            print(str(error), file=sys.stderr)
            return 1
        dispatched = addon._ndo_dispatch(parser, args)
        if dispatched is not None:
            return dispatched

    # Set up logging first
    global logger
    logger = setup_logging()

    # Set up Ctrl+C handler for graceful shutdown
    def signal_handler(sig, frame):
        # After a hang-up the terminal is gone and printing can fail; the
        # remote workers must be stopped regardless.
        try:
            print("\n\n🛑 Interrupt received (Ctrl+C). Shutting down gracefully...")
            logger.warning("User interrupt (Ctrl+C) received. Initiating shutdown...")
            print("Please wait while we clean up active operations...")
        except Exception:
            pass
        _stop_remote_workers()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    # A closed terminal or dropped SSH session (SIGHUP) or a kill (SIGTERM) would
    # otherwise leave the detached node workers and their extraction running.
    for _signal_name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, _signal_name):
            signal.signal(getattr(signal, _signal_name), signal_handler)
    logger.info("Signal handler registered for graceful shutdown")

    # Check environment dependencies first
    env_ready, missing_deps, install_instructions = check_environment()

    if not env_ready:
        print("\n⚠️  Missing Dependencies  ⚠️")
        print("=" * 40)
        print("The following dependencies are required but not found:")
        for dep in missing_deps:
            print("  - {}".format(dep))

        print("\nInstallation Instructions:")
        print("=" * 40)
        for instruction in install_instructions:
            print(instruction)

        # Check if running in GitBash on Windows to provide specific guidance
        if platform.system() == "Windows" and "MINGW" in os.environ.get("MSYSTEM", ""):
            print("\nYou appear to be running in GitBash on Windows.")
            print("This script requires sshpass which is not available in GitBash.")
            print("Options:")
            print("1. Use Windows Subsystem for Linux (WSL) instead")
            print("2. Run with --bash flag for limited Windows compatibility")
            print("   python nd-preupgrade-validation.py --bash")

        return 1

    # Continue with main function execution
    parser = _controller_parser()
    args = parser.parse_args()
    global _NDO_CONTEXT
    _NDO_CONTEXT = None
    if "--ndo" in sys.argv[1:]:
        try:
            if sys.version_info < (3, 8):
                raise RuntimeError("--ndo requires Python 3.8 or newer")
            IntegrationContext = _NDO_ADDON._ndo_ndo_integration__IntegrationContext
            _NDO_CONTEXT = IntegrationContext(args)
        except (ImportError, RuntimeError) as error:
            print("NDO initialization failed: {}".format(error))
            return 1

    print("Nexus Dashboard Pre-upgrade Validation Script")
    print(f"Running validation checks on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Get ND IP/hostname with validation
    nd_ip = args.ndip
    if not nd_ip:
        while True:
            nd_ip = input("Enter Nexus Dashboard IP address or hostname: ")
            if is_valid_host(nd_ip):
                break
            else:
                print(f"{FAIL} Invalid format. Please enter a valid IPv4/IPv6 address or hostname (e.g., 192.168.1.1, 2001:db8::1, or nd.example.com)")
    else:
        # Also validate if provided via command line
        if not is_valid_host(nd_ip):
            print(f"{FAIL} Invalid format: {nd_ip}")
            print("Please enter a valid IPv4/IPv6 address or hostname (e.g., 192.168.1.1, 2001:db8::1, or nd.example.com)")
            return 1

    # Get password. Command-line passwords are visible to every local user
    # (process list) and land in shell history, so they still work but warn.
    _argv_password_warning = ("WARNING: {} on the command line is deprecated: other local users "
                              "can read it from the process list, and it is saved in shell history. "
                              "Use the prompt or the {} environment variable instead.")
    env_rescue_password = os.environ.pop("ND_RESCUE_PASSWORD", None)
    env_api_password = os.environ.pop("ND_API_PASSWORD", None)
    password = args.password
    if password:
        print(_argv_password_warning.format("-p/--password", "ND_RESCUE_PASSWORD"), file=sys.stderr)
    elif env_rescue_password:
        password = env_rescue_password
    if not password:
        password = getpass.getpass("Enter password for rescue-user: ")

    # Collect API credentials if a non-default domain was explicitly specified.
    # The API account (e.g. an LDAP/TACACS+ user) may differ from rescue-user.
    api_username = args.api_username or "admin"
    api_password = args.api_password or None
    if api_password:
        print(_argv_password_warning.format("--api-password", "ND_API_PASSWORD"), file=sys.stderr)
    elif env_api_password:
        api_password = env_api_password
    if args.domain and args.domain != "DefaultAuth":
        if not args.api_username:
            _u = input(f"Enter API username for domain '{args.domain}' [admin]: ").strip()
            api_username = _u if _u else "admin"
        if not api_password:
            _p = getpass.getpass(f"Enter API password for '{api_username}@{args.domain}' (press Enter to use rescue-user password): ")
            api_password = _p if _p else None

    print()  # Add blank line

    # Create ND node manager
    node_manager = NDNodeManager(nd_ip, "rescue-user", password)

    try:
        # Connect to the Nexus Dashboard
        print(f"Connecting to Nexus Dashboard at {nd_ip}...")
        if not node_manager.connect():
            print(f"{FAIL} Failed to connect to Nexus Dashboard. Please check credentials and network connectivity.")
            return 1

        # Capture live system configuration once up front. The parsed top-level
        # fields are cached on node_manager for cluster-level checks (including
        # ND 3.2 deployment-mode applicability) and for later node consumers.
        # Failure is non-fatal; dependent checks retain conservative fallbacks.
        node_manager.get_system_config()

        # Get version information (connection already established, so legacy mode is set if needed)
        logger.info("Getting Nexus Dashboard version")
        version = None
        try:
            import subprocess

            # Use node_manager's SSH command builder which includes legacy mode if needed
            cmd = node_manager.build_ssh_command(nd_ip, "acs version") + " 2>/dev/null"
            process = _run_bounded(cmd)
            stdout, stderr = process.stdout, process.stderr

            if process.returncode == 0:
                output = stdout.decode('utf-8')
                match = re.search(r'Nexus Dashboard\s+(\S+)', output)
                if match:
                    version = match.group(1)
                    print(f"Successfully connected to Nexus Dashboard at {nd_ip}")
                    print(f"Nexus Dashboard version: {version}")

        except Exception as e:
            logger.error(f"Error getting version: {str(e)}")

        if not version:
            try:
                process = _run_bounded(node_manager.build_ssh_command(nd_ip, "acs cluster all"))
                if process.returncode == 0:
                    table = acs_cluster_all_to_show_nodes(process.stdout.decode("utf-8", "replace"))
                    version = _nd21_version_from_node_table(table)
                    if version:
                        print(f"Successfully connected to Nexus Dashboard at {nd_ip}")
                        print(f"Nexus Dashboard version: {version}")
            except Exception as e:
                logger.debug(f"Could not read ND 2.1 firmware version: {e}")

        if not version:
            print(f"{FAIL} Unable to determine Nexus Dashboard version.")
            print("The script was able to connect but could not parse version output from 'acs version'.")
            print("Please verify the ND is healthy and rerun the script.")
            return 1

        node_manager.version = version

        # Determine whether the 4.1.x local-execution path is required.
        # Version 4.1.x has a rescue-user /tmp permission restriction that prevents
        # the worker script from extracting tech supports on the node.  The workaround
        # is to download each tech support to the local machine and run the worker script
        # locally instead.  This applies to ANY 4.1.x build (4.1.1, 4.1.2, etc.) and
        # does NOT apply to 3.x, 2.x, 4.0.x, 4.2.x, or higher.
        use_local_mode = False
        if version:
            try:
                _v_parts = version.split('.')
                _v_major = int(_v_parts[0]) if len(_v_parts) > 0 else 0
                _v_minor = int(''.join(c for c in _v_parts[1] if c.isdigit())) if len(_v_parts) > 1 else 0
                if _v_major == 4 and _v_minor == 1:
                    use_local_mode = True
                    logger.info(f"Version {version} is 4.1.x — local execution mode enabled")
            except Exception:
                pass

        if use_local_mode:
            print(f"\n{WARNING} Detected ND version {version} (4.1.x)")
            print("  rescue-user does not have write access to /tmp on 4.1.x nodes.")
            print("  Tech supports will be downloaded to this machine and analyzed locally.")
            print("  No root password is required.\n")

        # Discover nodes
        print("Discovering Nexus Dashboard nodes...")
        nodes = node_manager.discover_nodes()

        if not nodes:
            print(f"{FAIL} No nodes found in the Nexus Dashboard cluster")
            return 1

        print(f"Found {len(nodes)} Nexus Dashboard nodes")
        print("---------------------------------------")
        for node in nodes:
            role = node.get('role', 'Unknown')
            print(f"\t{node['name']} - {role} ({node['ip']})")
        print("---------------------------------------")

        # Check disk space on all nodes before proceeding
        print("\nChecking disk space on all nodes...")
        nodes_with_space_issues = []
        nodes_healthy = []

        for node in nodes:
            # Skip inactive nodes
            if node.get('status', '').lower() != 'active':
                logger.info(f"Skipping disk space check for inactive node {node['name']}")
                continue

            print(f"Checking {node['name']}...", end=" ")
            is_healthy, over_threshold_dirs, error_msg = node_manager.check_node_disk_space(node)

            if is_healthy:
                print(f"{PASS}")
                nodes_healthy.append(node['name'])
            else:
                print(f"{FAIL}")
                nodes_with_space_issues.append({
                    'node': node,
                    'directories': over_threshold_dirs,
                    'error': error_msg
                })
        
        # Initialize storage check result (will be populated during storage device check)
        storage_check_result = {"status": "NOTRUN"}  # Default status
        
        # Check storage devices
        print("\nChecking storage disks on all nodes...")
        nodes_with_issues = []
        nodes_unverified = []
        nodes_healthy = []

        for node in nodes:
            # Skip inactive nodes
            if node.get("status", "").lower() != "active":
                logger.info(
                    f"Skipping storage disks check for inactive node {node['name']}"
                )
                continue

            print(f"Checking {node['name']}...", end=" ")
            is_healthy, error_msg, storage_output = node_manager.verify_node_storage(node)
            
            # Debug logging for storage output
            logger.debug(f"[Storage] Node {node['name']} - is_healthy: {is_healthy}, error_msg: {error_msg}, storage_output length: {len(storage_output)}")

            if is_healthy:
                print(f"{PASS}")
                nodes_healthy.append(node["name"])
            elif not storage_output:
                # No storage output: the node could not be queried (timeout, SSH or command error).
                print(f"{WARNING}")
                logger.warning(f"[Storage] Node {node['name']} could not be verified: {error_msg}")
                nodes_unverified.append(f"{node['name']}: Could not verify storage devices ({error_msg})")
            else:
                print(f"{FAIL}")
                logger.warning(f"[Storage] Node {node['name']} failed. Storing output of length {len(storage_output)}")
                nodes_with_issues.append(
                    {
                        "node": node,
                        "error": error_msg,
                        "storage_output": storage_output,
                    }
                )
        
        _summarize_storage_results(storage_check_result, nodes_with_issues, nodes_unverified, nodes_healthy)

        print("\nChecking OpenSearch interface statistics index size...", end=" ")
        statsdb_result = check_interface_statsdb(node_manager, version)
        print({"PASS": PASS, "WARNING": WARNING}.get(statsdb_result["status"], FAIL))
        storage_check_result["extra_checks"] = {"interface_statsdb_check": statsdb_result}

        if nodes_with_issues:
            # Display the full 'acs verify storage' output for failed nodes
            print("\n" + "="*80)
            print("Storage Device Check - Detailed Output")
            print("="*80)
            for item in nodes_with_issues:
                node_name = item["node"]["name"]
                storage_output = item.get("storage_output", "")
                logger.debug(f"[Storage] Displaying output for {node_name}, length: {len(storage_output)}")
                print(f"\n{node_name}:")
                print("-" * 40)
                if storage_output:
                    print(storage_output)
                else:
                    print("(No storage output captured)")
                    logger.warning(f"[Storage] No storage output available for {node_name}")
                print("-" * 40)
            print("="*80 + "\n")
            
            while True:
                choice = (
                    input(
                        f"\nDo you want to continue with validation on {len(nodes)} node(s)? (y/n): "
                    )
                    .lower()
                    .strip()
                )
                if choice in ["y", "yes"]:
                    print("Proceeding with validation...")
                    break
                elif choice in ["n", "no"]:
                    print("Validation cancelled by user.")
                    return 0
                else:
                    print("Please enter 'y' for yes or 'n' for no.")

        # For versions below 4.1.1, check for large eventmonitoring log files
        nodes_with_large_logs = []
        if version and not version.startswith('4.1.1'):
            print("\nChecking for large eventmonitoring log files...")

            for node in nodes:
                # Skip inactive nodes
                if node.get('status', '').lower() != 'active':
                    logger.info(f"Skipping eventmonitoring check for inactive node {node['name']}")
                    continue

                # Skip nodes that already failed disk space check
                if any(issue['node']['name'] == node['name'] for issue in nodes_with_space_issues):
                    continue

                print(f"Checking {node['name']}...", end=" ")
                is_healthy, large_files, error_msg = node_manager.check_eventmonitoring_logs(node)

                if is_healthy:
                    print(f"{PASS}")
                else:
                    print(f"{FAIL}")
                    nodes_with_large_logs.append({
                        'node': node,
                        'large_files': large_files,
                        'error': error_msg
                    })

        # If any nodes have large log files, report them and exclude from validation
        if nodes_with_large_logs:
            print(f"\n{FAIL} Large Eventmonitoring Log Files Detected")
            print("="*80)
            print("The following nodes have eventmonitoring log files >= 1G:\n")

            for issue in nodes_with_large_logs:
                node = issue['node']
                large_files = issue['large_files']

                print(f"{node['name']} ({node['ip']}):")
                if large_files:
                    for file_size in large_files:
                        print(f"  • File size: {file_size}")
                else:
                    print(f"  • {issue['error']}")

                print(f"  {WARNING} Tech support will not be collected for {node['name']}")
                print(f"  Recommendation: Contact TAC to help resolve this issue before")
                print(f"                  collecting tech support on {node['name']}\n")

            # Filter out nodes with large log files from the nodes list
            failed_node_names = [issue['node']['name'] for issue in nodes_with_large_logs]
            nodes = [node for node in nodes if node['name'] not in failed_node_names]

            if not nodes:
                print(f"\n{FAIL} All nodes have large eventmonitoring log files. Cannot proceed with validation.")
                print("Please resolve the eventmonitoring log issues and rerun the script.\n")
                return 1

            print(f"{WARNING} Proceeding with validation on {len(nodes)} node(s) that passed the eventmonitoring check:")
            for node in nodes:
                print(f"  - {node['name']} ({node['ip']})")

            # Ask user for confirmation
            while True:
                choice = input(f"\nDo you want to continue with validation on {len(nodes)} node(s)? (y/n): ").lower().strip()
                if choice in ['y', 'yes']:
                    print("Proceeding with nodes that passed eventmonitoring check...")
                    # Update node_manager to use only healthy nodes
                    node_manager.nodes = nodes
                    break
                elif choice in ['n', 'no']:
                    print("Validation cancelled by user.")
                    return 0
                else:
                    print("Please enter 'y' for yes or 'n' for no.")
            print()

        # If any nodes have space issues, report them and exclude from validation
        if nodes_with_space_issues:
            print(f"\n{FAIL} Disk Space Issues Detected")
            print("="*80)
            print("The following nodes have directories at or above the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+):\n")

            for issue in nodes_with_space_issues:
                node = issue['node']
                directories = issue['directories']

                print(f"{node['name']} ({node['ip']}):")
                if directories:
                    for mount_point, usage_pct in directories:
                        print(f"  • {mount_point}: {usage_pct:.0f}% full")
                else:
                    print(f"  • {issue['error']}")

                print(f"  {WARNING} Script will not run on {node['name']}")
                if directories:
                    print(f"  Recommendation: Contact TAC to help clear these directories before")
                else:
                    print(f"  Recommendation: Verify the node is reachable and responsive before")
                print(f"                  rerunning the script against {node['name']}\n")

            # Filter out nodes with space issues from the nodes list
            failed_node_names = [issue['node']['name'] for issue in nodes_with_space_issues]
            nodes = [node for node in nodes if node['name'] not in failed_node_names]

            if not nodes:
                print(f"\n{FAIL} All nodes have disk space issues. Cannot proceed with validation.")
                print("Please resolve the disk space issues and rerun the script.\n")
                return 1

            print(f"{WARNING} Proceeding with validation on {len(nodes)} node(s) that passed disk space check:")
            for node in nodes:
                print(f"  - {node['name']} ({node['ip']})")

            # Ask user for confirmation
            while True:
                choice = input(f"\nDo you want to continue with validation on {len(nodes)} node(s)? (y/n): ").lower().strip()
                if choice in ['y', 'yes']:
                    print("Proceeding with nodes that passed disk space check...")
                    # Update node_manager to use only healthy nodes
                    node_manager.nodes = nodes
                    break
                elif choice in ['n', 'no']:
                    print("Validation cancelled by user.")
                    return 0
                else:
                    print("Please enter 'y' for yes or 'n' for no.")
            print()

        # Check for inactive nodes and get user confirmation
        inactive_nodes = [node for node in nodes if node.get('status', '').lower() != 'active']
        active_nodes = [node for node in nodes if node.get('status', '').lower() == 'active']

        if inactive_nodes:
            print(f"\n{WARNING} Inactive Nodes Detected")
            print("="*50)
            print("The following Nexus Dashboard nodes are currently INACTIVE:")
            for node in inactive_nodes:
                status = node.get('status', 'Unknown')
                print(f"  - {node['name']} ({node['ip']}) - Status: {status}")

            print(f"\nActive nodes available for validation: {len(active_nodes)}")
            for node in active_nodes:
                print(f"  - {node['name']} ({node['ip']})")

            if not active_nodes:
                print(f"\n{FAIL} No active nodes available for validation. Cannot proceed.")
                return 1

            print(f"\n{WARNING} Inactive nodes will be skipped during validation operations.")
            print("Tech support operations and validations will only run on active nodes.")

            while True:
                choice = input(f"\nDo you want to continue with validation on {len(active_nodes)} active node(s)? (y/n): ").lower().strip()
                if choice in ['y', 'yes']:
                    print("Proceeding with active nodes only...")
                    # Update the node_manager to use only active nodes
                    node_manager.nodes = active_nodes
                    nodes = active_nodes
                    break
                elif choice in ['n', 'no']:
                    print("Validation cancelled by user.")
                    return 0
                else:
                    print("Please enter 'y' for yes or 'n' for no.")
        else:
            print(f"\n{PASS} All {len(nodes)} nodes are active and have healthy disk space (below the 80% usage threshold; /logs/k8/kubelet 90% on ND 4.3+).")
            print(f"{PASS} All nodes are ready for validation.")
            active_nodes = nodes

        # Run diagnostic mode if requested
        if args.diagnose:
            print("\n" + "="*80)
            print("  DIAGNOSTIC MODE")
            print("="*80)
            return run_diagnostic_mode(node_manager, nodes)

        # Check system resources for optimal concurrency
        resources = check_system_resources()
        max_concurrent = resources.get("recommended_parallelism", 2)

        # Only display resource info when more than one node is detected
        if len(nodes) > 1:
            print(f"\nSystem resource assessment:")
            print(f"  CPU cores: {resources.get('cpu_count', 'unknown')}")
            print(f"  Memory: {resources.get('memory_gb', 'unknown')} GB")
            print(f"  Current load: {resources.get('load_5min', 'unknown')}")
            print(f"  Recommended concurrent nodes: {max_concurrent}")
            if len(nodes) > max_concurrent:
                print(f"  Note: Nodes will be processed in {math.ceil(len(nodes)/max_concurrent)} batches for optimal performance")
            print()

        # Normal mode - ask about tech support generation
        print("Do you want to generate new tech supports for analysis?")
        print("1. Generate new tech supports for analysis")
        print("2. Use existing tech supports on all nodes")

        tech_choice = input("\nEnter your choice (1/2): ")

        # Store skipped nodes information for final report
        skipped_nodes_info = {
            'disk_space_issues': nodes_with_space_issues if nodes_with_space_issues else [],
            'large_log_files': nodes_with_large_logs if nodes_with_large_logs else []
        }

        # Process all nodes - resource-optimized
        # Save the results to ensure we can access debug_data after the report is generated
        results = process_all_nodes(node_manager, tech_choice, version, password, args.debug, skipped_nodes_info, storage_check_result, use_local_mode, domain=args.domain or "DefaultAuth", api_username=api_username, api_password=api_password)

        # Display debug mode warning at the very end, after the report
        if args.debug and results and "_debug_info" in results:
            # Get debug info from results
            debug_info = results["_debug_info"]
            # Only show warning if there were successful nodes
            if debug_info["successful_nodes"]:
                warning_message = f"\n{WARNING} Debug mode enabled: Temporary files were NOT removed from nodes."
                warning_message += f"\nTemporary files remain in {debug_info['base_dir']} on each node for debugging purposes."
                print(warning_message)

        if _NDO_CONTEXT:
            if not results:
                return 1
            return _NDO_CONTEXT.finalize(
                node_manager, version, results, NDAPIClient,
                api_username or "admin", api_password or password,
                args.domain or "DefaultAuth"
            )
        return 0 if results else 1

    except Exception as e:
        print(f"{FAIL} An error occurred: {str(e)}")
        logger.exception("Unhandled exception in main")
        return 1
    finally:
        # Disconnect from ND
        node_manager.disconnect()

def run_diagnostic_mode(node_manager, nodes):
    """Run diagnostic tests to identify issues with worker script execution"""
    print("Running diagnostic tests on all nodes...")
    print("This will help identify issues with Python interpreters and worker script execution.\n")
    
    script_manager = WorkerScriptManager(node_manager)
    results = {}
    
    # Load the worker script content first
    try:
        worker_script_content = get_worker_script_content()
    except Exception as e:
        print(f"{FAIL} Failed to load worker script: {str(e)}")
        return 1
    
    for node in nodes:
        print(f"Diagnosing node {node['name']} ({node['ip']})...")
        node_results = {
            'python_interpreters': [],
            'worker_deployment': False,
            'test_execution': False,
            'errors': []
        }
        
        try:
            # Test Python interpreters
            interpreters = script_manager.check_python_availability(node)
            node_results['python_interpreters'] = interpreters
            
            if interpreters:
                print(f"  {PASS} Found {len(interpreters)} Python interpreter(s):")
                for interp in interpreters:
                    print(f"    - {interp['interpreter']}: {interp['version']} at {interp['path']}")
            else:
                print(f"  {FAIL} No Python interpreters found")
                node_results['errors'].append("No Python interpreters found")
            
            # Test worker script deployment
            print(f"  Testing worker script deployment...")
            deployed_script_path = script_manager.deploy_worker_script(node, worker_script_content)
            if deployed_script_path:
                node_results['worker_deployment'] = True
                print(f"  {PASS} Worker script deployed successfully at {deployed_script_path}")
                
                # Test a simple Python execution
                print(f"  Testing Python execution...")
                import subprocess
                import shlex
                cmd = node_manager.build_ssh_command(node['ip'], "cd /tmp/ndpreupgradecheck && python3 -c 'print(\\\"Python test successful\\\")' 2>&1 || python -c 'print(\\\"Python test successful\\\")' 2>&1 || python2 -c 'print(\\\"Python test successful\\\")' 2>&1")
                
                process = _run_bounded(cmd)
                stdout, stderr = process.stdout, process.stderr
                output = stdout.decode('utf-8') + stderr.decode('utf-8')
                
                if "Python test successful" in output:
                    node_results['test_execution'] = True
                    print(f"  {PASS} Python execution test passed")
                else:
                    print(f"  {FAIL} Python execution test failed: {output}")
                    node_results['errors'].append(f"Python execution failed: {output}")
                
                # Test basic worker script syntax
                print(f"  Testing worker script syntax...")
                syntax_cmd = node_manager.build_ssh_command(node['ip'], "cd /tmp/ndpreupgradecheck && python3 -m py_compile nd_worker.py 2>&1 || python -m py_compile nd_worker.py 2>&1 || python2 -m py_compile nd_worker.py 2>&1")
                
                process = _run_bounded(syntax_cmd)
                stdout, stderr = process.stdout, process.stderr
                syntax_output = stdout.decode('utf-8') + stderr.decode('utf-8')
                
                if not syntax_output.strip() or "Compiled successfully" in syntax_output:
                    print(f"  {PASS} Worker script syntax check passed")
                else:
                    print(f"  {FAIL} Worker script syntax issues: {syntax_output}")
                    node_results['errors'].append(f"Syntax error: {syntax_output}")
                
            else:
                print(f"  {FAIL} Worker script deployment failed")
                node_results['errors'].append("Worker script deployment failed")
        
        except Exception as e:
            error_msg = f"Diagnostic error: {str(e)}"
            print(f"  {FAIL} {error_msg}")
            node_results['errors'].append(error_msg)
        
        results[node['name']] = node_results
        print()
    
    # Summary
    print("="*80)
    print("DIAGNOSTIC SUMMARY")
    print("="*80)
    
    all_good = True
    for node_name, result in results.items():
        print(f"\nNode {node_name}:")
        
        if result['python_interpreters']:
            print(f"  {PASS} Python interpreters available: {len(result['python_interpreters'])}")
        else:
            print(f"  {FAIL} No Python interpreters found")
            all_good = False
        
        if result['worker_deployment']:
            print(f"  {PASS} Worker script deployment successful")
        else:
            print(f"  {FAIL} Worker script deployment failed")
            all_good = False
        
        if result['test_execution']:
            print(f"  {PASS} Python execution test passed")
        else:
            print(f"  {FAIL} Python execution test failed")
            all_good = False
        
        if result['errors']:
            print(f"  {FAIL} Errors detected:")
            for error in result['errors']:
                print(f"    - {error}")
            all_good = False
    
    print("\n" + "="*80)
    if all_good:
        print(f"{PASS} All diagnostic tests passed!")
        print("Your environment should be ready to run the worker scripts.")
    else:
        print(f"{FAIL} Some diagnostic tests failed.")
        print("Please address the issues above before running the full validation.")
    
    print("="*80)
    return 0 if all_good else 1

if __name__ == "__main__":
    sys.exit(main())
