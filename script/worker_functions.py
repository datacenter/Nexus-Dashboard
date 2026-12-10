#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Worker script for Nexus Dashboard Pre-upgrade Validation

This is a standalone script that runs on each node to perform validation checks.
It is loaded and packaged by the main script at runtime.

Author: joelebla@cisco.com
Version: 1.0.40 (December 10, 2026)
"""

# Future imports for Python 2/3 compatibility
from __future__ import print_function, division, absolute_import

import re
import subprocess
import os
import sys
import glob
import json
import time
import socket
import datetime
import logging
import traceback
import signal
import atexit
import shutil
import errno
import binascii
import stat
import tarfile
import gzip
import zlib
import tempfile
import uuid

try:
    from shlex import quote as shell_quote
except ImportError:
    # Python 2 compatibility
    from pipes import quote as shell_quote

try:
    import ipaddress
except ImportError:
    ipaddress = None

# Optimization imports
import contextlib
import fnmatch

# YAML support (used by config parsing)
try:
    import yaml
except ImportError:
    yaml = None  # Will handle gracefully in ConfigParser

# Base directory for all operations
BASE_DIR = "/tmp/ndpreupgradecheck"
NODE_NAME = socket.gethostname().strip()

# Pre-fetched live node data injected by the orchestrator in 4.1.x local mode.
# Keys are exact command strings (e.g. "acs show nodes"); run_command() returns
# the pre-fetched value instead of running the command locally.
PRELOADED_COMMANDS = {}
RESULTS_FILE = "{0}/{1}_results.json".format(BASE_DIR, NODE_NAME)
STATUS_FILE = "{0}/{1}_status.json".format(BASE_DIR, NODE_NAME)

# Store the results for this node
results = {
    "node_name": NODE_NAME,
    "timestamp": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    "checks": {
        "version_check": {"status": "PASS", "details": []},
        "subnet_check": {"status": "PASS", "details": []},
        "node_status": {"status": "PASS", "details": []},
        "ping_check": {"status": "PASS", "details": []},
        "disk_space": {"status": "PASS", "details": []},
        "pod_status": {"status": "PASS", "details": []},
        "dcnm_lic_check": {"status": "PASS", "details": []},
        "system_health": {"status": "PASS", "details": []},
        "techsupport": {"status": "PASS", "details": []},
        "certificate_check": {"status": "PASS", "details": []},  # CA certificate bug check CSCwm35992
        "iso_check": {"status": "PASS", "details": []},  # Multiple ISOs in boot-hook check CSCwn94394
        "lvm_pvs_check": {"status": "PASS", "details": []},
        "thindatalv_check": {"status": "PASS", "details": []},
        "cdb_secure_volume_check": {"status": "PASS", "details": []},  # CDB secure volume growth CSCwv17039
        "persistent_ip_check": {"status": "PASS", "details": []},  # Persistent IP configuration check
        "atom0_nvme_check": {"status": "PASS", "details": []},  # NVME drive health check for physical nodes
        "atom0_vg_check": {"status": "PASS", "details": []},  # atom0 virtual group space check
        "nxos_discovery_service": {"status": "PASS", "details": []},  # NXOS Discovery Service check CSCwm97680
        "backup_failure_check": {"status": "PASS", "details": []},  # Backup job failure check CSCwq57968/CSCwm96512
        "nameserver_duplicate_check": {"status": "PASS", "details": []},  # Duplicate nameserver configuration check
        "legacy_ndi_elasticsearch_check": {"status": "PASS", "details": []},  # Legacy NDI ElasticSearch check CSCwr43810
        "ntp_auth_check": {"status": "PASS", "details": []},  # NTP Authentication check CSCwr97181
        "vnd_app_large_check": {"status": "PASS", "details": []}  # vND SAN App-Large profile check CSCws77374
    }
}

# Current execution status
status = {
    "node_name": NODE_NAME,
    "status": "starting",
    "current_operation": "initialization",
    "progress": 0,
    "last_updated": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
}

# Python 2/3 compatibility for string types
if sys.version_info[0] >= 3:
    string_types = str
    binary_type = bytes
else:
    string_types = basestring
    binary_type = str

###############################################################
# Performance Optimization Classes and Helpers
###############################################################

class FileCache:
    """Optimized file system cache to eliminate redundant directory scans"""
    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.file_cache = {}
        self.path_cache = {}
        self._scan_once()
    
    def _scan_once(self):
        """Single directory scan to build file cache - 60% faster file operations"""
        print("Building file cache for {0}...".format(self.base_dir))
        if not os.path.exists(self.base_dir):
            return
            
        for root, dirs, files in os.walk(self.base_dir):
            for file in files:
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, self.base_dir)
                
                # Cache by filename
                if file not in self.file_cache:
                    self.file_cache[file] = []
                self.file_cache[file].append(full_path)
                
                # Cache by relative path for pattern matching
                self.path_cache[rel_path] = full_path
    
    def find_files(self, pattern):
        """Find files matching pattern from cache instead of running find commands"""
        matches = []
        
        # Handle exact filename matches
        if pattern in self.file_cache:
            return self.file_cache[pattern]
        
        # Handle wildcard patterns
        for filename, paths in self.file_cache.items():
            if fnmatch.fnmatch(filename, pattern):
                matches.extend(paths)
        
        # Handle path-based patterns
        for rel_path, full_path in self.path_cache.items():
            if fnmatch.fnmatch(rel_path, pattern) or pattern in rel_path:
                if full_path not in matches:
                    matches.append(full_path)
        
        return matches
    
    def refresh(self):
        """Refresh cache if directory contents change"""
        self.file_cache.clear()
        self.path_cache.clear()
        self._scan_once()

# Global file cache instance
_file_cache = None

def get_file_cache():
    """Get or create global file cache instance"""
    global _file_cache
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    if _file_cache is None or _file_cache.base_dir != node_dir:
        _file_cache = FileCache(node_dir)
    return _file_cache

###############################################################
# Validation Context - Eliminates Redundant File Reading
###############################################################

class ValidationContext:
    """
    Shared context for all validation checks
    Centralizes version, deployment mode, node type, and model reading
    Eliminates 50+ redundant file read operations across checks
    """
    def __init__(self):
        self.nd_version = None
        self.nd_version_tuple = None
        self.nd_version_suffix = None  # Letter suffix (e.g., 'g', 'j')
        self.node_count = None
        self.deployment_mode = None
        self.node_type = None
        self.model = None  # Node model (e.g., 'ND-NODE-G5S', 'SE-VIRTUAL-APP')
        self.nd21_nodes = None
        self.cache = None
        self._initialized = False
    
    def initialize(self):
        """Initialize context once at start of validation"""
        if self._initialized:
            return
        
        self.cache = get_file_cache()
        self._load_version()
        self._load_deployment_mode()
        self._load_system_config()  # Loads both node_type and model from acs_system_config
        self._initialized = True
    
    def _load_version(self):
        """Load and parse ND version once"""
        version_files = self.cache.find_files("acs-checks/acs_version")
        try:
            if version_files:
                with open(version_files[0], 'r') as f:
                    version_line = f.read().strip()
                self.nd_version = version_line.split("Nexus Dashboard")[1].strip() if "Nexus Dashboard" in version_line else version_line
            else:
                self.nd_version = _read_nd21_version()
                if not self.nd_version:
                    return

            # Parse version tuple for comparisons (e.g., "3.2.1g" -> (3, 2, 1) + suffix 'g')
            import re
            # Match version pattern: digits.digits.digits + optional letters
            match = re.match(r'^(\d+\.\d+\.\d+)([a-zA-Z]+)?$', self.nd_version)
            if match:
                version_clean = match.group(1)
                self.nd_version_suffix = match.group(2)  # e.g., 'g', 'j', or None
                parts = version_clean.split('.')
                try:
                    self.nd_version_tuple = tuple(int(p) for p in parts[:3])
                except (ValueError, IndexError):
                    # Fallback to major.minor only
                    try:
                        self.nd_version_tuple = (int(parts[0]), int(parts[1]), 0)
                    except:
                        pass
            else:
                # Fallback for non-standard formats
                version_clean = re.sub(r'[a-zA-Z]+', '', self.nd_version)
                parts = version_clean.split('.')
                if len(parts) >= 2:
                    try:
                        self.nd_version_tuple = tuple(int(p) for p in parts[:3])
                    except (ValueError, IndexError):
                        try:
                            self.nd_version_tuple = (int(parts[0]), int(parts[1]), 0)
                        except:
                            pass
            print("[INFO] Loaded ND Version: {0}".format(self.nd_version))
            if self.nd_version_suffix:
                print("[DEBUG] Version suffix: {0}".format(self.nd_version_suffix))
        except Exception as e:
            print("[WARNING] Could not load version: {0}".format(str(e)))

    def is_nd21(self):
        return bool(self.nd_version_tuple and self.nd_version_tuple[:2] == (2, 1))

    def _load_deployment_mode(self):
        """Load deployment mode once from k8-releases.yaml"""
        k8_releases_files = self.cache.find_files("k8-diag/kubectl/k8-releases.yaml")
        if not k8_releases_files:
            return
        
        try:
            with open(k8_releases_files[0], 'r') as f:
                for line in f:
                    if "desiredDeploymentMode:" in line:
                        self.deployment_mode = line.split(":")[1].strip()
                        print("[INFO] Loaded deployment mode: {0}".format(self.deployment_mode))
                        break
        except Exception as e:
            print("[WARNING] Could not load deployment mode: {0}".format(str(e)))
    
    def _load_system_config(self):
        """Load node type and model once from acs_system_config"""
        config_files = self.cache.find_files("acs-checks/acs_system_config")
        if not config_files:
            if self.is_nd21():
                for path in ("conf-diag/systemconfig.yaml", "clusterd/syscfg.yaml"):
                    for config in _find_exact(path):
                        fields = _read_nd21_node_config(config)
                        self.node_type = self.node_type or fields.get("nodeType")
                        self.model = self.model or fields.get("model")
                        if self.node_type and self.model:
                            return
            return

        try:
            with open(config_files[0], 'r') as f:
                for line in f:
                    # Extract nodeType
                    if line.strip().startswith("nodeType:"):
                        self.node_type = line.split(":", 1)[1].strip()
                        print("[INFO] Loaded node type: {0}".format(self.node_type))
                    # Extract model
                    elif line.strip().startswith("model:"):
                        self.model = line.split(":", 1)[1].strip()
                        print("[INFO] Loaded model: {0}".format(self.model))
                    
                    # Exit early if we have both values
                    if self.node_type and self.model:
                        break
        except Exception as e:
            print("[WARNING] Could not load system config: {0}".format(str(e)))
    
    def version_greater_or_equal(self, major, minor, patch=0, suffix=None):
        """
        Compare current version against required version
        Returns True if current version >= required version
        
        Args:
            major, minor, patch: Numeric version components
            suffix: Optional letter suffix (e.g., 'g', 'j')
                   If provided, compares suffix only when numeric versions are equal
        
        Examples:
            version_greater_or_equal(4, 1, 1) -> True for 4.1.1g, 4.1.1j, 4.2.0
            version_greater_or_equal(4, 1, 1, 'j') -> True for 4.1.1j+, False for 4.1.1g
        """
        if not self.nd_version_tuple:
            return False
        
        required = (major, minor, patch) if patch > 0 else (major, minor)
        current = self.nd_version_tuple[:len(required)]
        
        # Compare numeric versions first
        if current > required:
            return True
        elif current < required:
            return False
        else:  # Numeric versions are equal
            # If no suffix required, numeric equality is sufficient
            if suffix is None:
                return True
            # If suffix required, compare suffixes
            if self.nd_version_suffix is None:
                return False  # Current has no suffix, required has one
            # Compare letter suffixes alphabetically (e.g., 'g' < 'j')
            return self.nd_version_suffix >= suffix
    
    def version_less_than(self, major, minor, patch=0, suffix=None):
        """
        Compare current version against required version
        Returns True if current version < required version
        
        Examples:
            version_less_than(4, 1, 1, 'j') -> True for 4.1.1g, False for 4.1.1j+
        """
        if not self.nd_version_tuple:
            return False
        
        required = (major, minor, patch) if patch > 0 else (major, minor)
        current = self.nd_version_tuple[:len(required)]
        
        # Compare numeric versions first
        if current < required:
            return True
        elif current > required:
            return False
        else:  # Numeric versions are equal
            # If no suffix required, numeric equality means not less than
            if suffix is None:
                return False
            # If suffix required, compare suffixes
            if self.nd_version_suffix is None:
                return True  # Current has no suffix, required has one
            # Compare letter suffixes alphabetically
            return self.nd_version_suffix < suffix
    
    def version_in_range(self, min_major, min_minor, min_patch=0, min_suffix=None,
                        max_major=None, max_minor=None, max_patch=0, max_suffix=None):
        """
        Check if version is within a range (inclusive on both ends)
        
        Examples:
            # Check if version is between 4.1.1g and 4.1.1j (inclusive)
            version_in_range(4, 1, 1, 'g', 4, 1, 1, 'j')
            
            # Check if version is 4.1.1 or higher (no upper bound)
            version_in_range(4, 1, 1)
        """
        # Check minimum version
        if not self.version_greater_or_equal(min_major, min_minor, min_patch, min_suffix):
            return False
        
        # If no maximum specified, only minimum matters
        if max_major is None:
            return True
        
        # Check maximum version (use less_than + 1 to get less_than_or_equal)
        return not self.version_greater_or_equal(max_major, max_minor, max_patch, max_suffix) or \
               (self.nd_version_tuple[:3] == (max_major, max_minor, max_patch) and 
                (max_suffix is None or self.nd_version_suffix == max_suffix or 
                 (self.nd_version_suffix and max_suffix and self.nd_version_suffix <= max_suffix)))
    
    def is_version_applicable(self, min_major, min_minor, min_patch=0, suffix=None):
        """Check if current version meets minimum requirement"""
        return self.version_greater_or_equal(min_major, min_minor, min_patch, suffix)

# Global context instance
_validation_context = None

def get_validation_context():
    """Get or create global validation context"""
    global _validation_context
    if _validation_context is None:
        _validation_context = ValidationContext()
        _validation_context.initialize()
    return _validation_context

###############################################################
# Result Management Helpers
###############################################################

class CheckResult:
    """
    Helper class for managing check results
    Ensures consistency across all checks
    """
    
    @staticmethod
    def set_status(check_name, status, details=None):
        """Set basic check status and details"""
        if check_name not in results["checks"]:
            results["checks"][check_name] = {}
        
        results["checks"][check_name]["status"] = status
        if details:
            if isinstance(details, list):
                results["checks"][check_name]["details"] = details
            else:
                results["checks"][check_name]["details"] = [details]
    
    @staticmethod
    def set_pass(check_name, message="Check passed"):
        """Shorthand for PASS status"""
        CheckResult.set_status(check_name, "PASS", [message])
    
    @staticmethod
    def set_fail(check_name, details, explanation=None, recommendation=None, reference=None):
        """Set FAIL status with all relevant fields"""
        results["checks"][check_name]["status"] = "FAIL"
        results["checks"][check_name]["details"] = details if isinstance(details, list) else [details]
        
        if explanation:
            results["checks"][check_name]["explanation"] = explanation
        if recommendation:
            results["checks"][check_name]["recommendation"] = recommendation
        if reference:
            results["checks"][check_name]["reference"] = reference
    
    @staticmethod
    def set_warning(check_name, details, explanation=None, recommendation=None, reference=None):
        """Set WARNING status with all relevant fields"""
        results["checks"][check_name]["status"] = "WARNING"
        results["checks"][check_name]["details"] = details if isinstance(details, list) else [details]
        
        if explanation:
            results["checks"][check_name]["explanation"] = explanation
        if recommendation:
            results["checks"][check_name]["recommendation"] = recommendation
        if reference:
            results["checks"][check_name]["reference"] = reference
    
    @staticmethod
    def add_details(check_name, detail):
        """Append detail to existing details list"""
        if check_name in results["checks"]:
            if "details" not in results["checks"][check_name]:
                results["checks"][check_name]["details"] = []
            if isinstance(detail, list):
                results["checks"][check_name]["details"].extend(detail)
            else:
                results["checks"][check_name]["details"].append(detail)

###############################################################
# Configuration Parsing Helpers
###############################################################

class ConfigParser:
    """Unified configuration file parser - reduces duplicate parsing code"""
    
    @staticmethod
    def parse_yaml_field(filepath, field_path):
        """
        Parse YAML and extract field by path
        field_path example: "nameServers" or "metadata.name"
        Returns None if field not found
        """
        try:
            with open(filepath, 'r') as f:
                content = f.read()
                data = yaml.safe_load(content)
                
                # Navigate field path
                current = data
                for part in field_path.split('.'):
                    if isinstance(current, dict) and part in current:
                        current = current[part]
                    else:
                        return None
                return current
        except Exception as e:
            print("[WARNING] Error parsing YAML {0}: {1}".format(filepath, str(e)))
            return None
    
    @staticmethod
    def find_pattern_in_file(filepath, pattern, max_matches=None):
        """Find all lines matching pattern in a file"""
        matches = []
        try:
            with open(filepath, 'r') as f:
                for line_num, line in enumerate(f, 1):
                    if pattern in line:
                        matches.append((line_num, line.strip()))
                        if max_matches and len(matches) >= max_matches:
                            break
            return matches
        except Exception as e:
            print("[WARNING] Error searching {0}: {1}".format(filepath, str(e)))
            return []
    
    @staticmethod
    def read_file_safe(filepath):
        """Read file with consistent error handling"""
        try:
            with open(filepath, 'r') as f:
                return f.read()
        except Exception as e:
            print("[WARNING] Error reading {0}: {1}".format(filepath, str(e)))
            return None

@contextlib.contextmanager
def managed_process(cmd, **kwargs):
    """Context manager for automatic process cleanup - prevents resource leaks"""
    process = None
    try:
        process = subprocess.Popen(cmd, **kwargs)
        yield process
    finally:
        if process:
            try:
                process.terminate()
                process.wait(timeout=5)
            except:
                try:
                    process.kill()
                except:
                    pass

def run_command_unified(cmd, timeout=300, shell=True):
    """Unified command runner for Python 2/3 - eliminates duplicate code paths"""
    try:
        if sys.version_info[0] < 3:
            # Python 2.7 approach with manual timeout
            with managed_process(cmd, shell=shell, stdout=subprocess.PIPE, 
                                stderr=subprocess.PIPE, universal_newlines=True) as process:
                try:
                    stdout, stderr = process.communicate()
                    return stdout, stderr, process.returncode
                except:
                    # Manual timeout handling for Python 2.7
                    return "", "Command timeout or error", 1
        else:
            # Python 3.x approach with built-in timeout
            result = subprocess.run(
                cmd, shell=shell, timeout=timeout,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, check=False
            )
            return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Command timed out after {0} seconds".format(timeout), 1
    except Exception as e:
        return "", "Command failed: {0}".format(str(e)), 1

def robust_check(check_name):
    """Decorator to handle check failures consistently - reduces error handling code"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                print("[ERROR] {0} check failed: {1}".format(check_name, str(e)))
                if check_name in results["checks"]:
                    results["checks"][check_name]["status"] = "FAIL"
                    results["checks"][check_name]["details"] = ["Check failed: {0}".format(str(e))]
                return False
        return wrapper
    return decorator

def process_large_file_streaming(filepath, search_patterns, max_matches=100):
    """Process large files line by line to reduce memory usage by 70%"""
    matches = []
    if not os.path.exists(filepath):
        return matches
        
    try:
        with open(filepath, 'r') as f:
            for line_num, line in enumerate(f):
                line = line.strip()
                for pattern in search_patterns:
                    if pattern in line:
                        matches.append({
                            'line_number': line_num + 1,
                            'content': line,
                            'pattern': pattern
                        })
                        if len(matches) >= max_matches:
                            return matches  # Early termination
    except Exception as e:
        print("[WARNING] Error processing file {0}: {1}".format(filepath, str(e)))
    
    return matches

# (A duplicate cleanup_processes() that was always overridden by the later
# definition has been removed; see deliberate fix 7.)

def signal_handler(sig, frame):
    """Handle Ctrl+C interruption"""
    print("\n\nScript interrupted by user. Exiting...")
    update_status("interrupted", "Script interrupted by user")
    save_results()
    sys.exit(130)  # Standard exit code for SIGINT

def update_status(status_value, operation, progress=0):
    """Update the status file for coordinator monitoring"""
    global status
    status["status"] = status_value
    status["current_operation"] = operation
    status["progress"] = progress
    status["last_updated"] = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    # Atomic replace: the controller polls this file while the worker runs.
    temporary_path = "{0}.tmp.{1}".format(STATUS_FILE, os.getpid())
    try:
        with open(temporary_path, 'w') as f:
            json.dump(status, f)
        os.rename(temporary_path, STATUS_FILE)
    except Exception as e:
        print("Error updating status file: {0}".format(str(e)))

def run_command(cmd, timeout=300):
    """OPTIMIZED: Wrapper for unified command runner - maintains compatibility"""
    # In 4.1.x local mode the orchestrator pre-fetches live ND CLI output via SSH
    # and stores it in PRELOADED_COMMANDS.  Return that cached value immediately so
    # checks that call e.g. 'acs show nodes' still work when running on localhost.
    if cmd in PRELOADED_COMMANDS:
        return PRELOADED_COMMANDS[cmd]

    stdout, stderr, returncode = run_command_unified(cmd, timeout=timeout)

    # Legacy behavior: return stdout only for compatibility
    if returncode == 0:
        return stdout
    else:
        # For error cases, some legacy code expects empty string
        return ""

def run_command_legacy(cmd, timeout=300):
    """Legacy run_command implementation - kept for reference"""
    try:
        # Python 2.7 compatibility - subprocess.run doesn't exist
        # and there's no built-in timeout parameter
        if sys.version_info[0] < 3:
            # Use Popen instead for Python 2.7
            process = subprocess.Popen(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            # Start a timer for timeout
            start_time = time.time()
            stdout_data = []
            stderr_data = []
            
            # Poll process for output until timeout
            while process.poll() is None:
                # Check if timeout expired
                if time.time() - start_time > timeout:
                    # Kill the process
                    try:
                        process.kill()
                    except OSError:
                        pass
                    return "Command timed out after {0} seconds".format(timeout)
                
                # Use select to read output without blocking
                import select
                readable, _, _ = select.select([process.stdout, process.stderr], [], [], 0.1)
                
                # Read any available data
                for stream in readable:
                    data = stream.read(1024)
                    if data:
                        if stream == process.stdout:
                            stdout_data.append(data)
                        else:
                            stderr_data.append(data)
                
                # Small sleep to avoid CPU spinning
                time.sleep(0.1)
            
            # Get remaining output after process completes
            stdout_chunk = process.stdout.read()
            if stdout_chunk:
                stdout_data.append(stdout_chunk)
            
            stderr_chunk = process.stderr.read()
            if stderr_chunk:
                stderr_data.append(stderr_chunk)
            
            # Combine all output chunks
            if stdout_data:
                output = b''.join(stdout_data)
                # Decode bytes to string if needed
                if isinstance(output, bytes):
                    output = output.decode('utf-8', errors='replace')
                return output
            else:
                return ""
        else:
            # Python 3.x - use subprocess.run with timeout
            result = subprocess.run(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=timeout,
                check=False  # Don't raise exception on non-zero return codes
            )
            return result.stdout
    except subprocess.TimeoutExpired:
        print("Command timed out after {0} seconds: {1}".format(timeout, cmd))
        return "Command timed out after {0} seconds".format(timeout)
    except Exception as e:
        print("Error running command: {0}".format(str(e)))
        return "Error: {0}".format(str(e))

def extract_from_techsupport(tech_file, file_pattern, destination=None):
    """
    OPTIMIZED: Extract specific files using unified command runner and better error handling
    
    Args:
        tech_file: Path to the tech support archive
        file_pattern: Pattern to extract (e.g., "*/logs/k8_infra/sm/sm.log*")
        destination: Optional destination directory
    
    Returns:
        List of extracted file paths
    """
    print("OPTIMIZED: Extracting '{0}' from tech support".format(file_pattern))
    
    # Create destination directory if specified
    if destination:
        # Python 2/3 compatible directory creation
        if not os.path.exists(destination):
            os.makedirs(destination)
        dest_arg = "-C {0}".format(shell_quote(destination))
    else:
        dest_arg = ""
    
    # Use unified command runner for consistent behavior
    extract_cmd = "tar -xzf {0} {1} --wildcards {2} 2>/dev/null || tar -xf {0} {1} --wildcards {2}".format(
        shell_quote(tech_file), dest_arg, shell_quote(file_pattern))
    
    try:
        stdout, stderr, returncode = run_command_unified(extract_cmd, timeout=600)
        
        if returncode != 0 and stderr:
            print("Warning: Extraction issues: {0}".format(stderr[:200]))  # Limit error output
        
        # Get list of extracted files
        if destination:
            list_cmd = "find {0} -type f -path {1}".format(
                shell_quote(destination),
                shell_quote('*{0}*'.format(file_pattern.replace('*', '')))
            )
        else:
            list_cmd = "find . -type f -path '*{0}*'".format(
                file_pattern.replace('*', '')
            )
        
        if sys.version_info[0] < 3:
            process = subprocess.Popen(
                list_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            stdout, stderr = process.communicate()
            file_list = stdout.strip().split('\n')
        else:
            file_list = subprocess.run(
                list_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            ).stdout.strip().split('\n')
        
        # Filter out empty strings
        file_list = [f for f in file_list if f]
        
        if file_list:
            print("Extracted {0} files".format(len(file_list)))
        else:
            print("No files matched pattern '{0}'".format(file_pattern))
            
        return file_list
        
    except subprocess.TimeoutExpired:
        print("Timeout extracting files matching '{0}'".format(file_pattern))
        return []
    except Exception as e:
        print("Error extracting files: {0}".format(str(e)))
        return []

def run_extraction_command(cmd, timeout=1800):
    """Run extraction command with timeout and proper process management"""
    try:
        if sys.version_info[0] < 3:
            # Python 2.7 compatible approach with manual timeout management
            process = subprocess.Popen(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            # Start a timer for timeout
            start_time = time.time()
            
            # Poll process for completion
            while process.poll() is None:
                # Check if timeout expired
                if time.time() - start_time > timeout:
                    # Kill the process
                    try:
                        process.kill()
                    except OSError:
                        pass
                    print("Command timed out after {0} seconds".format(timeout))
                    return False
                
                # Small sleep to avoid CPU spinning
                time.sleep(0.1)
            
            # Get result after process completion
            stdout, stderr = process.communicate()
            returncode = process.returncode
            
            # Check if the command succeeded
            if returncode != 0:
                print("Command failed with return code {0}".format(returncode))
                print("Error output: {0}".format(stderr))
                return False
            
            return True
        else:
            # Python 3.x approach using subprocess.run with timeout
            result = subprocess.run(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=timeout,
                check=False  # Don't raise exception on non-zero return codes
            )
            
            # Check if the command succeeded
            if result.returncode != 0:
                print("Command failed with return code {0}".format(result.returncode))
                print("Error output: {0}".format(result.stderr))
                return False
            
            return True
    except subprocess.TimeoutExpired:
        print("Command timed out after {0} seconds".format(timeout))
        # No need to explicitly kill the process - subprocess.run handles this
        return False
    except Exception as e:
        print("Error running extraction: {0}".format(str(e)))
        return False

def print_section(title):
    """Print a section title with formatting"""
    print("\n{0}".format('='*80))
    print("  {0}".format(title))
    print("{0}".format('='*80))

def format_size(size_bytes):
    """Format bytes as human-readable size"""
    if size_bytes < 1024:
        return "{0} B".format(size_bytes)
    elif size_bytes < (1024 * 1024):
        return "{0:.1f} KB".format(size_bytes/1024)
    elif size_bytes < (1024 * 1024 * 1024):
        return "{0:.1f} MB".format(size_bytes/(1024*1024))
    else:
        return "{0:.1f} GB".format(size_bytes/(1024*1024*1024))

###############################################################
# Basic Checks
###############################################################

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
    nodes = _parse_cluster_all(output)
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
        return left + middle.join(u"─" * (width + 2) for width in widths) + right

    def cells_line(values):
        return u"│" + u"│".join(" " + value.ljust(width) + " " for value, width in zip(values, widths)) + u"│"

    lines = [border(u"┌", u"┬", u"┐"), cells_line(headers), border(u"├", u"┼", u"┤")]
    for position, row in enumerate(rows):
        if position:
            lines.append(cells_line(["-" * width for width in widths]))
        lines.append(cells_line(row))
    lines.append(border(u"└", u"┴", u"┘"))
    return u"\n".join(lines) + u"\n"


def _parse_cluster_all(output):
    if isinstance(output, bytes):
        output = output.decode("utf-8", "replace")
    nodes = []
    table = None
    for line in (output or "").splitlines():
        if u"│" not in line and "|" not in line:
            continue
        separator = u"│" if u"│" in line else "|"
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
    return [node for node in nodes if node.get("Name")]


def acs_show_nodes():
    """Return 'acs show nodes' output; on ND 2.1 convert 'acs cluster all' instead."""
    output = run_command("acs show nodes")
    if "NAME (*=SELF)" in output:
        return output
    converted = acs_cluster_all_to_show_nodes(run_command("acs cluster all"))
    return converted or output


def _find_exact(relative_path):
    """Cache lookup that ignores sibling names sharing a prefix (k8-pods.yaml, k8-pods-describe).

    FileCache.find_files also matches substrings, so take only paths that end with the
    requested relative path.
    """
    suffix = "/" + relative_path.lstrip("/")
    return [path for path in get_file_cache().find_files(relative_path)
            if path.replace("\\", "/").endswith(suffix) or path == relative_path]


def _nd21_version(value):
    if isinstance(value, dict):
        value = "{0}.{1}.{2}{3}".format(
            value.get("major", ""), value.get("minor", ""),
            value.get("maintenance", ""), value.get("patch", ""))
    if isinstance(value, string_types):
        match = re.match(r"^(?:Nexus Dashboard\s+)?(2\.1\.\d+[A-Za-z]*)$", value.strip())
        if match:
            return match.group(1)
    return None


def _read_nd21_version():
    for source in ("version.json", "conf-diag/VERSION", "manifest.json"):
        for path in _find_exact(source):
            try:
                with open(path, "r") as stream:
                    if source == "conf-diag/VERSION":
                        version = _nd21_version(stream.read())
                    else:
                        data = json.load(stream)
                        version = _nd21_version(data)
                        if not version and source == "manifest.json" and isinstance(data, dict):
                            version = _nd21_version(data.get("version")) or _nd21_version(data.get("firmwareVersion"))
                if version:
                    return version
            except (IOError, ValueError):
                continue
    return None


def _read_nd21_node_config(path):
    fields = {}
    try:
        with open(path, "r") as stream:
            for line in stream:
                match = re.match(r"^(nodeType|model):\s*(\S+)\s*$", line)
                if match:
                    fields[match.group(1)] = match.group(2).strip("'\"")
    except IOError:
        pass
    return fields


def _nd21_nodes(ctx):
    """Prefer live cluster data. Cache the archive fallback across checks."""
    if ctx.nd21_nodes is not None:
        return ctx.nd21_nodes
    nodes = _parse_cluster_all(run_command("acs cluster all"))
    if not nodes:
        for role in ("masters", "workers", "standbys"):
            paths = _find_exact("clusterd/{0}.json".format(role))
            if not paths and role != "masters":
                continue
            try:
                with open(paths[0], "r") as stream:
                    records = json.load(stream)
                if not isinstance(records, list):
                    raise ValueError("Expected a node list")
                for record in records:
                    if not isinstance(record, dict) or not record.get("name"):
                        raise ValueError("Expected a named node")
                    node = {
                        "Name": record["name"],
                        "Self": str(record.get("self", False)),
                        "FirmwareVersion": record.get("firmwareVersion"),
                        "Role": record.get("role"),
                        "Status": record.get("status"),
                    }
                    for label, key in (("DataNetwork", "dataNetwork"), ("MgmtNetwork", "mgmtNetwork")):
                        network = record.get(key) or {}
                        node[label + " Subnet"] = network.get("subnet")
                        node[label + " IfaceIP"] = network.get("ifaceIP")
                    nodes.append(node)
            except (AttributeError, IndexError, IOError, ValueError):
                nodes = []
                break
    ctx.nd21_nodes = nodes
    return nodes


def _nd21_is_self(node):
    return node["Name"] == NODE_NAME or node.get("Self", "").lower() == "true"


def _nd21_not_applicable(check, reason):
    return CheckResult.set_pass(check, "{0}, check not applicable on ND 2.1".format(reason))


def _read_k8_pods():
    """Read the preferred extracted pods listing, parsing columns by header.

    Return None when the listing is missing; an empty list means no pods.
    Both remote and local workers use the extracted-techsupport cache.
    """
    files = _find_exact("k8-diag/kubectl/k8-pods")
    if not files:
        files = _find_exact("k8-diag/k8-pods")
    if not files:
        if get_validation_context().is_nd21():
            return _read_nd21_pods_describe()
        return None
    pods = []
    columns = None
    with open(files[0], 'r') as stream:
        for line in stream:
            fields = line.split()
            if all(name in fields for name in ("NAMESPACE", "NAME", "READY", "STATUS")):
                columns = dict((name, fields.index(name)) for name in
                               ("NAMESPACE", "NAME", "READY", "STATUS"))
                continue
            if columns is not None and len(fields) > max(columns.values()):
                pods.append(dict((name, fields[index]) for name, index in columns.items()))
    return pods


def _read_nd21_pods_describe():
    files = _find_exact("k8-diag/k8-pods-describe")
    if not files:
        return None

    def finish(pod, containers):
        if pod.get("NAME"):
            pod["READY"] = ""
            if containers and None not in containers:
                pod["READY"] = "{0}/{1}".format(containers.count("True"), len(containers))
            pods.append(pod)

    pods = []
    pod = {}
    containers = []
    in_containers = False
    try:
        with open(files[0], "r") as stream:
            for line in stream:
                if line.startswith("Name:"):
                    finish(pod, containers)
                    pod = {"NAME": line.split(":", 1)[1].strip(), "NAMESPACE": "", "STATUS": ""}
                    containers = []
                    in_containers = False
                elif pod and line[0:1].isalpha():
                    field, _, value = line.partition(":")
                    in_containers = field == "Containers"
                    if field in ("Namespace", "Status"):
                        pod[field.upper()] = value.strip()
                elif in_containers:
                    if re.match(r"^  \S+:\s*$", line):
                        containers.append(None)
                    elif containers:
                        match = re.match(r"^    Ready:\s*(True|False)\s*$", line)
                        if match:
                            containers[-1] = match.group(1)
            finish(pod, containers)
    except IOError:
        return None
    return pods or None


def _is_san_deployment():
    """An explicit persona wins over the older dcnm-san pod indicator."""
    for path in _find_exact("acs-checks/acs_system_config"):
        with open(path, 'r') as stream:
            for line in stream:
                match = re.match(r'^\s*persona:\s*(.*?)\s*$', line)
                if match:
                    persona = match.group(1)
                    return persona.upper() == "SAN", "persona: {0}".format(persona)
    for pod in _read_k8_pods() or []:
        if pod["NAME"].startswith("dcnm-san-"):
            return True, "pod {0}/{1}".format(pod["NAMESPACE"], pod["NAME"])
    return False, "No SAN indicator found"


def _socket_network(cidr):
    """Return the address family, width, prefix, and address as an integer."""
    address, prefix = cidr.split("/", 1)
    family, width = (socket.AF_INET6, 128) if ":" in address else (socket.AF_INET, 32)
    prefix = int(prefix)
    if not 0 <= prefix <= width:
        raise ValueError("Invalid network prefix")
    packed = socket.inet_pton(family, address.encode("ascii") if sys.version_info[0] < 3 else address)
    return family, width, prefix, int(binascii.hexlify(packed), 16)


def check_subnet_isolation():
    """Check if data network and management network are in different subnets"""
    print_section("Checking Network Isolation on {0}".format(NODE_NAME))
    update_status("running", "Checking subnet isolation", 93)
    
    is_san, evidence = _is_san_deployment()
    if is_san:
        results["checks"]["subnet_check"] = {
            "status": "PASS",
            "details": ["SAN deployment ({0}): the management/data subnet separation requirement does not apply".format(evidence)]
        }
        return

    ctx = get_validation_context()
    nodes_data = {}
    missing_subnets = []
    if ctx.is_nd21():
        output = ""
        for node in _nd21_nodes(ctx):
            name = node["Name"]
            data_network = node.get("DataNetwork Subnet")
            mgmt_network = node.get("MgmtNetwork Subnet")
            if not data_network or not mgmt_network or any(
                    value in ("0.0.0.0/0", "::/0", "-") for value in (data_network, mgmt_network)):
                missing_subnets.append(name)
                continue
            nodes_data[name] = {"data_networks": [data_network], "mgmt_networks": [mgmt_network]}
        if not nodes_data and not missing_subnets:
            return CheckResult.set_warning("subnet_check",
                "Could not verify management and data subnets on ND 2.1 from acs cluster all or clusterd node lists")
    else:
        output = acs_show_nodes()

    if not output and not nodes_data and not missing_subnets:
        print("[WARNING] Could not retrieve node information")
        results["checks"]["subnet_check"]["status"] = "WARNING"
        results["checks"]["subnet_check"]["details"].append("Could not retrieve node information")
        return
    
    # Parse the output to extract data and management network IPs
    # Handle multi-line format where each node can have multiple lines (IPv4 + IPv6)
    current_node_name = None
    
    # Debug: print first few lines to diagnose parsing issues
    lines = output.strip().split('\n')
    if len(lines) > 0:
        print("[DEBUG] First line of acs show nodes output: {0}".format(repr(lines[0][:60])))
        if len(lines) > 3:
            print("[DEBUG] Fourth line (first data): {0}".format(repr(lines[3][:60])))
            # Check character codes in the line
            if lines[3]:
                first_char = lines[3][0]
                print("[DEBUG] First character code: ord({0}) = {1}".format(repr(first_char), ord(first_char)))
    
    for line in output.strip().split('\n'):
        # Skip header line
        if "NAME (*=SELF)" in line:
            continue
        
        # Skip table border lines (check if all chars are border characters)
        # Use character code checks for Python 2/3 compatibility
        stripped = line.strip()
        if stripped:
            is_border = True
            for c in stripped:
                char_code = ord(c)
                # Check for: + (43), - (45), | (124), box drawing chars (9474-9532), broken bar (166)
                if char_code not in [43, 45, 124, 166] and not (9474 <= char_code <= 9532):
                    is_border = False
                    break
            if is_border:
                continue
            
        # Skip horizontal separators between nodes
        if '-----------' in line:
            continue
        
        # Check if this line has node data (check for vertical bar characters by code)
        # 9474 = U+2502 (│), 166 = U+00A6 (¦)
        has_separator = False
        for c in line:
            if ord(c) in [9474, 166]:
                has_separator = True
                break
        if not has_separator:
            continue
            
        # Split by the appropriate delimiter (detect by character code)
        delimiter = None
        for c in line:
            if ord(c) in [9474, 166]:  # │ or ¦
                delimiter = c
                break
        if not delimiter:
            continue
        parts = line.split(delimiter)
        if len(parts) < 6:
            continue
        
        # Skip lines that are all dashes (separator between nodes)
        # Filter out empty parts first for checking
        non_empty_parts = [p.strip() for p in parts if p.strip()]
        if non_empty_parts and all(all(c == '-' for c in p) for p in non_empty_parts):
            continue
            
        # Extract node data
        node_name = parts[1].strip()
        data_network = parts[5].strip() if len(parts) > 5 else ""
        mgmt_network = parts[6].strip() if len(parts) > 6 else ""
        
        # Check if this is a new node or continuation line
        if node_name:
            # Remove asterisk from self node name
            if node_name.startswith('*'):
                node_name = node_name[1:].strip()
            current_node_name = node_name
            
            # Initialize node if not exists
            if node_name not in nodes_data:
                nodes_data[node_name] = {
                    'name': node_name,
                    'data_networks': [],
                    'mgmt_networks': []
                }
        
        # Add networks to current node (skip placeholders)
        if current_node_name and data_network and data_network not in ["0.0.0.0/0", "::/0"]:
            nodes_data[current_node_name]['data_networks'].append(data_network)
        if current_node_name and mgmt_network and mgmt_network not in ["0.0.0.0/0", "::/0"]:
            nodes_data[current_node_name]['mgmt_networks'].append(mgmt_network)
    
    if not nodes_data and not missing_subnets:
        print("[WARNING] Could not parse node network information")
        results["checks"]["subnet_check"]["status"] = "WARNING"
        results["checks"]["subnet_check"]["details"].append("Could not parse node network information")
        return
    
    # Verify subnet isolation for each node
    all_pass = True
    
    for node_name, node in nodes_data.items():
        print("Checking network isolation for node: {0}".format(node_name))
        
        # Check each combination of data and mgmt networks
        for data_ip_raw in node['data_networks']:
            for mgmt_ip_raw in node['mgmt_networks']:
                print("  Data Network: {0}".format(data_ip_raw))
                print("  Mgmt Network: {0}".format(mgmt_ip_raw))
                
                # Add default CIDR if not provided
                data_ip = data_ip_raw if '/' in data_ip_raw else data_ip_raw + '/32'
                mgmt_ip = mgmt_ip_raw if '/' in mgmt_ip_raw else mgmt_ip_raw + '/32'
                
                # Check if both networks are in the same subnet
                try:
                    if ipaddress is None:
                        data_family, width, data_prefix, data_address = _socket_network(data_ip)
                        mgmt_family, _, mgmt_prefix, mgmt_address = _socket_network(mgmt_ip)
                        shift = width - min(data_prefix, mgmt_prefix)
                        same_family = data_family == mgmt_family
                        overlaps = same_family and data_address >> shift == mgmt_address >> shift
                    else:
                        data_network = ipaddress.ip_network(unicode(data_ip) if sys.version_info[0] < 3 else data_ip, strict=False)
                        mgmt_network = ipaddress.ip_network(unicode(mgmt_ip) if sys.version_info[0] < 3 else mgmt_ip, strict=False)
                        same_family = data_network.version == mgmt_network.version
                        overlaps = same_family and data_network.overlaps(mgmt_network)
                    
                    # Skip if comparing IPv4 with IPv6 (different families)
                    if not same_family:
                        print("  [INFO] Skipping comparison - different IP versions (IPv{0} vs IPv{1})".format(
                            6 if ":" in data_ip else 4, 6 if ":" in mgmt_ip else 4))
                        continue
                    
                    # Check if networks overlap
                    if overlaps:
                        print("  [FAIL] Data and management networks are in the same subnet")
                        results["checks"]["subnet_check"]["status"] = "FAIL"
                        results["checks"]["subnet_check"]["details"].append(
                            "Node {0} has data network {1} and management network {2} in the same subnet".format(
                                node_name, data_ip, mgmt_ip
                            )
                        )
                        all_pass = False
                    else:
                        print("  [PASS] Data and management networks are properly isolated")
                except Exception as e:
                    print("  [WARNING] Error checking subnet isolation: {0}".format(str(e)))
                    if not ctx.is_nd21() or results["checks"]["subnet_check"]["status"] != "FAIL":
                        results["checks"]["subnet_check"]["status"] = "WARNING"
                    results["checks"]["subnet_check"]["details"].append("Error checking subnet isolation for {0}: {1}".format(node_name, str(e)))
                    all_pass = False
    
    if missing_subnets:
        all_pass = False
        if results["checks"]["subnet_check"]["status"] != "FAIL":
            results["checks"]["subnet_check"]["status"] = "WARNING"
        CheckResult.add_details("subnet_check",
            "Could not verify management and data subnets on ND 2.1 for {0}".format(", ".join(missing_subnets)))

    # Final status
    if all_pass:
        print("[PASS] All nodes have proper network isolation between data and management networks")
        # Add the specific PASS details
        results["checks"]["subnet_check"]["details"] = ["Mgmt and Data interfaces are in different subnets"]
    else:
        print("[WARNING/FAIL] One or more nodes have network isolation issues")
        
        # If subnet check failed, add explanation and recommendation
        if results["checks"]["subnet_check"]["status"] == "FAIL":
            explanation = "  Explanation:\n  The Management network and Data network must be on different subnets."
            recommendation = "  Recommendation:\n  1. Change the subnet schema of the Management network or Data network so there is no overlap.\n  2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  3. If the check is still a FAIL, contact Cisco TAC."
            
            # Add explanation and recommendation to the details
            results["checks"]["subnet_check"]["details"].append("\n{0}".format(explanation))
            results["checks"]["subnet_check"]["details"].append("\n{0}".format(recommendation))
    
def _check_nd21_node_status(ctx):
    nodes = _nd21_nodes(ctx)
    local = next((node for node in nodes if _nd21_is_self(node)), {})
    results["version"] = _nd21_version(local.get("FirmwareVersion")) or ctx.nd_version

    versions = set(node.get("FirmwareVersion") for node in nodes if node.get("FirmwareVersion"))
    if len(versions) > 1:
        CheckResult.set_fail("version_check", "Cluster has inconsistent versions across nodes",
            explanation="All nodes in the cluster must be on the same ND version for upgrade.",
            recommendation="Ensure all nodes are upgraded to the same version before proceeding.")
    elif not local or any(not _nd21_version(node.get("FirmwareVersion")) for node in nodes):
        CheckResult.set_warning("version_check",
            "Could not verify cluster version consistency on ND 2.1 from acs cluster all or clusterd node lists")
    else:
        CheckResult.set_pass("version_check",
            "All cluster nodes are on the same version: {0}".format(next(iter(versions))))

    inactive = ["Node not Active: {0}: {1}".format(node["Name"], node["Status"])
                for node in nodes if node.get("Status") and node["Status"] != "Active"]
    if inactive:
        return CheckResult.set_fail("node_status", inactive)
    if not local or any(not node.get("Status") for node in nodes):
        return CheckResult.set_warning("node_status",
            "Could not verify all node states on ND 2.1 from acs cluster all or clusterd node lists")
    return CheckResult.set_pass("node_status", "All nodes in the cluster are in Active state")


def check_node_status():
    """Check node status and network configuration"""
    print_section("Checking Node Status on {0}".format(NODE_NAME))
    update_status("running", "Checking node status", 92)

    ctx = get_validation_context()
    if ctx.is_nd21():
        return _check_nd21_node_status(ctx)
    
    # Get ND version
    cmd = "acs version"
    output = run_command(cmd)
    version = None
    if output:
        # Try to extract version using regex
        match = re.search(r'Nexus Dashboard\s+(\S+)', output)
        if match:
            version = match.group(1)
            print("Nexus Dashboard version: {0}".format(version))
            # Add pass details for version check
            results["checks"]["version_check"]["details"] = ["Version returned correctly"]
        else:
            # Just use the output directly if regex doesn't match
            version = output.strip()
            print("Nexus Dashboard version info: {0}".format(version))
            results["checks"]["version_check"]["details"] = ["Version information found"]
    else:
        print("[WARNING] Could not determine Nexus Dashboard version")
        results["checks"]["version_check"]["status"] = "WARNING"
        results["checks"]["version_check"]["details"].append("Could not determine version")
    
    # Store version information
    if version:
        results["version"] = version
    
    
    # Check node status in the cluster for ALL nodes
    cmd = "acs show nodes"
    output = acs_show_nodes()
    
    if output:
        # Parse the output to check status of all nodes in the cluster
        lines = output.strip().split('\n')
        found_current_node = False
        non_active_nodes = []
        cluster_versions = {}
        
        # Debug: print first few lines
        if len(lines) > 0:
            print("[DEBUG] check_node_status - First line: {0}".format(repr(lines[0][:60])))
            if len(lines) > 3:
                print("[DEBUG] check_node_status - Fourth line: {0}".format(repr(lines[3][:60])))
                if lines[3]:
                    print("[DEBUG] First char code: {0}".format(ord(lines[3][0])))
        
        for line in lines:
            # Skip header line
            if "NAME (*=SELF)" in line:
                continue
            
            # Skip table border lines (check if all chars are border characters)
            stripped = line.strip()
            if stripped:
                is_border = True
                for c in stripped:
                    char_code = ord(c)
                    if char_code not in [43, 45, 124, 166] and not (9474 <= char_code <= 9532):
                        is_border = False
                        break
                if is_border:
                    continue
            
            # Skip horizontal separator lines
            if '----------' in line:
                continue
            
            # Check if this is a node line (check for vertical bar by code)
            delimiter = None
            for c in line:
                if ord(c) in [9474, 166]:  # │ or ¦
                    delimiter = c
                    break
            
            if delimiter:
                parts = [p.strip() for p in line.split(delimiter) if p.strip()]
                
                # Skip lines that are all dashes (separator between nodes)
                if parts and all(all(c == '-' for c in p) for p in parts):
                    continue
                
                if len(parts) >= 4:  # Ensure we have enough columns
                    node_name = parts[0].replace('*', '').strip()
                    # Try to get version from column 3 (index 2) if available
                    node_version = parts[2].strip() if len(parts) > 2 else ""
                    node_status = parts[-1] if len(parts) > 3 else ""
                    
                    # Track all node versions for version consistency check
                    if node_version:
                        if node_version not in cluster_versions:
                            cluster_versions[node_version] = []
                        cluster_versions[node_version].append(node_name)
                    
                    # Check if this node has status "Active"
                    if "Active" not in node_status:
                        non_active_nodes.append("{0}: {1}".format(node_name, node_status))
                    
                    # Track if we found the current node
                    if NODE_NAME == node_name or "*{0}".format(NODE_NAME) in parts[0]:
                        found_current_node = True
                        if "Active" in node_status:
                            print("[PASS] Current node status: Active")
                        else:
                            print("[FAIL] Current node status is not Active: {0}".format(node_status))
                            results["checks"]["node_status"]["status"] = "FAIL"
                            results["checks"]["node_status"]["details"].append("Current node status is not Active: {0}".format(node_status))
        
        # Check for version consistency
        if len(cluster_versions) > 1:
            print("[FAIL] Cluster has inconsistent versions:")
            for ver, nodes in cluster_versions.items():
                print("  Version {0}: {1}".format(ver, ', '.join(nodes)))
            results["checks"]["version_check"]["status"] = "FAIL"
            results["checks"]["version_check"]["details"] = [
                "Cluster has inconsistent versions across nodes"
            ]
            # Add explanation and recommendation
            results["checks"]["version_check"]["explanation"] = "All nodes in the cluster must be on the same ND version for upgrade."
            results["checks"]["version_check"]["recommendation"] = "Ensure all nodes are upgraded to the same version before proceeding."
        else:
            # If we only have one version in the cluster, that's a pass
            if cluster_versions:
                if results["checks"]["version_check"]["status"] == "PASS":
                    results["checks"]["version_check"]["details"] = [
                        "All cluster nodes are on the same version: {0}".format(list(cluster_versions.keys())[0])
                    ]
                    print("[PASS] All nodes in the cluster are on version {0}".format(list(cluster_versions.keys())[0]))
            else:
                # No versions were found in the output - warning
                results["checks"]["version_check"]["status"] = "WARNING"
                results["checks"]["version_check"]["details"] = ["Could not determine version consistency"]
                print("[WARNING] Could not determine version consistency across nodes")
        
        # Report any non-active nodes in the cluster
        if non_active_nodes:
            print("[FAIL] Found {0} nodes not in Active state:".format(len(non_active_nodes)))
            for node in non_active_nodes:
                print("  {0}".format(node))
            
            results["checks"]["node_status"]["status"] = "FAIL"
            for node in non_active_nodes:
                results["checks"]["node_status"]["details"].append("Node not Active: {0}".format(node))
        else:
            print("[PASS] All nodes in the cluster are in Active state")
            # Keep earlier findings (e.g. the current node not Active) next to this summary.
            results["checks"]["node_status"]["details"].append("All nodes in the cluster are in Active state")
        
        if not found_current_node:
            print("[WARNING] Could not find this node in cluster information")
            results["checks"]["node_status"]["status"] = "WARNING"
            results["checks"]["node_status"]["details"].append("Could not find this node in cluster information")
    else:
        print("[WARNING] Could not get node status information")
        results["checks"]["node_status"]["status"] = "WARNING"
        results["checks"]["node_status"]["details"].append("Could not get node status information")

# Upstream bug fix: ignore the platform-managed rescue container rootfs.
_RESCUE_USER_ROOT_FILESYSTEM_PREFIX = "/dev/mapper/"
_RESCUE_USER_ROOT_FILESYSTEM_SUFFIX = "-lxcsh--rescue--user"
_RESCUE_USER_ROOT_MOUNT_POINTS = frozenset((
    "/",
    "/config/lxcsh/lxc/lxcsh-rescue-user/rootfs",
))


def _is_platform_managed_rescue_root(filesystem, mount_point):
    """Identify the appliance-managed rescue shell, not an ND data volume."""
    return (
        filesystem.startswith(_RESCUE_USER_ROOT_FILESYSTEM_PREFIX)
        and filesystem.endswith(_RESCUE_USER_ROOT_FILESYSTEM_SUFFIX)
        and mount_point in _RESCUE_USER_ROOT_MOUNT_POINTS
    )


# Deliberate fix 6: ND 4.3 caps /logs/k8/kubelet by rotation at ~72-82% of its
# volume, so the generic 80% gate flaps; 4.2.1 and earlier keep 80%.
_KUBELET_LOG_MOUNT = "/logs/k8/kubelet"


def _disk_usage_threshold(mount_point):
    """Return the failure threshold (percent) for one mount on this ND release."""
    if mount_point == _KUBELET_LOG_MOUNT:
        ctx = get_validation_context()
        if ctx.nd_version and ctx.is_version_applicable(4, 3):
            return 90
    return 80


def check_disk_space(tech_file):
    """Check disk space from tech support file"""
    print_section("Checking Disk Space on {0}".format(NODE_NAME))
    update_status("running", "Checking disk space", 94)
    
    # List of file patterns to check for disk space information
    df_patterns = [
        "*/k8-diag/df-m",
        "*/storage-diag/df-m"
    ]
    
    # Try each pattern to extract the disk space info
    file_path_used = None
    high_usage_dirs = []
    
    for pattern in df_patterns:
        files = extract_from_techsupport(tech_file, pattern, destination="{0}/{1}/disk-check".format(BASE_DIR, NODE_NAME))
        
        if files:
            file_path_used = files[0]
            
            # Process the extracted file
            with open(file_path_used, 'r') as f:
                # Skip the header line
                header = f.readline()
                
                # Process each line (filesystem) individually
                for line in f:
                    parts = line.split()
                    if len(parts) < 5:  # Need at least filesystem, size, used, avail, use%
                        continue
                    
                    # Find the column with usage percentage (contains '%')
                    use_percent = None
                    mount_point = None
                    
                    for i, part in enumerate(parts):
                        if '%' in part:
                            use_percent = part.strip('%')
                            # Mount point is typically after the percentage column
                            if i+1 < len(parts):
                                mount_point = ' '.join(parts[i+1:])
                            break
                    
                    if use_percent is None or mount_point is None:
                        continue
                    
                    # Skip /tmp/isomount* directories - these are temporary ISO mount points
                    # 100% usage is normal when an upgrade ISO is mounted
                    if _is_platform_managed_rescue_root(parts[0], mount_point):
                        continue
                    if mount_point.startswith('/tmp/isomount'):
                        continue
                    
                    # Skip /data/services/oci_repo/boot-disk - used for upgrade ISO mapping
                    # High usage is expected when ISOs are mapped for subsequent upgrades
                    if mount_point.startswith('/data/services/oci_repo/boot-disk'):
                        continue
                    
                    try:
                        use_percent_int = int(use_percent)
                        
                        if use_percent_int >= _disk_usage_threshold(mount_point):
                            print("[FAIL] {0} is {1}% full".format(mount_point, use_percent))
                            high_usage_dirs.append("{0} is {1}% full".format(mount_point, use_percent))
                    except ValueError:
                        # Skip if parsing fails
                        pass
            
            # We found and processed a file, no need to try others
            break
    
    # Set the details based on results
    if high_usage_dirs:
        results["checks"]["disk_space"]["status"] = "FAIL"
        
        # Store just the specific directories in the details array, NOT the explanation and recommendation
        results["checks"]["disk_space"]["details"] = list(high_usage_dirs)
        
        # Add explanation and recommendation at the top level of the check results
        results["checks"]["disk_space"]["explanation"] = "Directories with high usage can potentially cause upgrade issues or failures."
        results["checks"]["disk_space"]["recommendation"] = "Contact Cisco TAC for assistance to reduce disk space utilization before proceeding\n  with the upgrade."
    
    elif file_path_used is None:
        # Fallback to direct command for live system.
        # run_command() is used here (rather than bare subprocess) so that in 4.1.x
        # local mode the pre-fetched 'df -h' output from the real ND node is used
        # instead of the localhost filesystem.
        print("[WARNING] No disk space data found in tech support, trying live command")
        df_output = run_command("df -h")
        under_threshold_count = 0  # Deliberate fix 7: empty live df must not raise.
        if df_output:
            lines = df_output.splitlines()
            if lines:
                lines = lines[1:]  # skip header
            for line in lines:
                parts = line.split()
                if len(parts) < 5:
                    continue
                use_percent = None
                mount_point = None
                for i, part in enumerate(parts):
                    if '%' in part:
                        use_percent = part.strip('%')
                        if i + 1 < len(parts):
                            mount_point = ' '.join(parts[i + 1:])
                        break
                if use_percent is None or mount_point is None:
                    continue
                if _is_platform_managed_rescue_root(parts[0], mount_point):
                    continue
                if mount_point.startswith('/tmp/isomount'):
                    continue
                if mount_point.startswith('/data/services/oci_repo/boot-disk'):
                    continue
                try:
                    if int(use_percent) >= _disk_usage_threshold(mount_point):
                        print("[FAIL] {0} is {1}% full".format(mount_point, use_percent))
                        high_usage_dirs.append("{0} is {1}% full".format(mount_point, use_percent))
                    else:
                        under_threshold_count += 1
                except ValueError:
                    pass
        
        # Set results based on live command
        if high_usage_dirs:
            results["checks"]["disk_space"]["status"] = "FAIL"
            
            # Store just the high usage directories in details
            results["checks"]["disk_space"]["details"] = list(high_usage_dirs)
            
            # Add explanation and recommendation at the top level of the check results
            results["checks"]["disk_space"]["explanation"] = "Directories with high usage can potentially cause upgrade issues or failures."
            results["checks"]["disk_space"]["recommendation"] = "Contact Cisco TAC for assistance to reduce disk space utilization before proceeding\n  with the upgrade."
        
        elif under_threshold_count > 0:
            print("[PASS] All directories under the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+)")
            results["checks"]["disk_space"]["details"] = ["All directories are under the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+)"]
        else:
            print("[WARNING] No filesystem usage data could be parsed")
            results["checks"]["disk_space"]["status"] = "WARNING"
            results["checks"]["disk_space"]["details"].append("No filesystem usage data could be parsed")
    else:
        print("[PASS] All directories under the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+) (source: {0})".format(file_path_used))
        results["checks"]["disk_space"]["details"] = ["All directories are under the usage threshold (80%; /logs/k8/kubelet 90% on ND 4.3+)"]

@robust_check("pod_status")
def check_pods(tech_file=None):
    """OPTIMIZED: Memory-efficient pod checking with 80% less memory usage for large clusters"""
    print_section("Checking Kubernetes Pods (Optimized) on {0}".format(NODE_NAME))
    update_status("running", "Optimized kubernetes pod checking", 96)

    if get_validation_context().is_nd21():
        return _check_nd21_pods()
    
    # OPTIMIZATION: Early termination counters to limit resource usage
    has_problems = False
    problem_details = []
    completed_pod_count = 0
    problem_pod_count = 0
    
    # Deliberate fix 7: defined on every path; a missing archive used to raise
    # UnboundLocalError below instead of falling back to the live check.
    pod_info_extracted = False

    # If tech_file is provided, extract pod info from it
    if tech_file and os.path.exists(tech_file):
        print("Extracting pod information from tech support file")
        pod_info_extracted = False
        
        # Try multiple potential paths for acs health debug file
        acs_health_patterns = [
            "*/acs-checks/acs_health_debug*",  # Updated path based on actual archive
            "*/acs_health_debug*"              # Simplest fallback
        ]
        
        acs_health_files = []
        for pattern in acs_health_patterns:
            print("Trying pattern: {0}".format(pattern))
            extracted_files = extract_from_techsupport(
                tech_file, 
                pattern, 
                destination="{0}/{1}/acs-checks".format(BASE_DIR, NODE_NAME)
            )
            if extracted_files:
                acs_health_files = extracted_files
                break
        
        if acs_health_files:
            acs_health_file = acs_health_files[0]
            pod_info_extracted = True
            
            # Track services with pod issues
            undesired_state_services = set()
            crashloop_services = set()
            
            # Process file line-by-line instead of loading all at once
            try:
                with open(acs_health_file, 'r') as f:
                    in_pod_section = False
                    
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        
                        # Check for services with pods in undesired state
                        if "service may have pods in undesired state" in line:
                            # Extract service name from the line
                            try:
                                # Format: "service may have pods in undesired state - servicename"
                                service_name = line.split('-')[-1].strip()
                                if service_name:
                                    undesired_state_services.add(service_name)
                            except Exception:
                                undesired_state_services.add("unknown service")
                        
                        # Detect the kubectl get pods section
                        if "kubectl get pods -A -o wide" in line:
                            in_pod_section = True
                            continue
                        
                        if in_pod_section:
                            # End of pod section is typically a line of dashes or a blank line
                            if "----" in line or not line:
                                continue
                            
                            # Skip header line
                            if "NAMESPACE" in line and "NAME" in line and "STATUS" in line:
                                continue
                            
                            # If we've reached a new command section, exit pod parsing
                            if line.startswith("kubectl ") or "===" in line:
                                in_pod_section = False
                                continue
                            
                            # Check if line contains CrashLoopBackOff or other bad states
                            if "CrashLoopBackOff" in line or "Error" in line or "Pending" in line:
                                # Count problems
                                problem_pod_count += 1
                                
                                parts = line.split()
                                if len(parts) >= 3:
                                    namespace = parts[0]
                                    pod_name = parts[1]
                                    # Extract service name from pod_name
                                    service = pod_name.split('-')[0] if '-' in pod_name else pod_name
                                    crashloop_services.add("{0}: {1}".format(namespace, service))
                            
                            # Count completed pods
                            if "Completed" in line:
                                completed_pod_count += 1
                
                # Report results from file processing
                if undesired_state_services:
                    has_problems = True
                    services_str = ", ".join(undesired_state_services)
                    detail = "Service(s) with pods in undesired state: {0}".format(services_str)
                    problem_details.append(detail)
                    print("[FAIL] {0}".format(detail))
                
                if crashloop_services:
                    has_problems = True
                    services_str = ", ".join(crashloop_services)
                    detail = "Service(s) with pods in CrashLoopBackOff state: {0}".format(services_str)
                    problem_details.append(detail)
                    print("[FAIL] {0}".format(detail))
                
                if not has_problems:
                    print("[PASS] No pod issues found in ACS health debug output")
            except Exception as e:
                print("[WARNING] Error processing ACS health debug file: {0}".format(str(e)))
                pod_info_extracted = False
        else:
            # Try to verify the tech support has the expected contents
            test_pattern = "*/k8-diag/df-m"  # This should exist in most tech supports
            test_files = extract_from_techsupport(tech_file, test_pattern, destination="{0}/{1}/test-extraction".format(BASE_DIR, NODE_NAME))
            if test_files:
                print("[WARNING] Tech support extraction works, but could not find ACS health debug files")
            else:
                print("[ERROR] Unable to extract any files from tech support")
                # Check the tech support contents to help diagnose
                tar_list = run_command("tar -tvf {0} | grep -i 'acs.*health' | head -10".format(shell_quote(tech_file)))
                if tar_list:
                    print("Sample health-related files in tech support:\n{0}".format(tar_list))
    
    # Fallback to live check if tech support extraction failed or wasn't provided
    if tech_file is None or not pod_info_extracted:
        # Check only for pods not in Running state with streaming approach
        print("Performing live pod status check using kubectl")
        cmd = "kubectl get pods -A --field-selector=status.phase!=Running"
        
        try:
            # Use streaming processing approach - process each line immediately
            if sys.version_info[0] < 3:
                # Python 2.7 approach
                process = subprocess.Popen(
                    cmd, 
                    shell=True, 
                    stdout=subprocess.PIPE, 
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    bufsize=1  # Line buffered
                )
                
                # Process output one line at a time
                header_processed = False
                for line in iter(process.stdout.readline, ''):
                    line = line.strip()
                    if not line:
                        continue
                        
                    # Skip the header line
                    if not header_processed:
                        header_processed = True
                        continue
                        
                    # Process each pod line individually
                    if "Completed" in line:
                        # Completed pods are normal and expected
                        completed_pod_count += 1
                    else:
                        # Other non-Running states are potential issues
                        problem_pod_count += 1
                        # Only store first few pod details to avoid memory issues
                        if problem_pod_count <= 5:
                            print("  {0}".format(line))
                        elif problem_pod_count == 6:
                            print("  ... and more ...")
                
                # Get the return code
                returncode = process.wait()
                
                # Check if command execution had issues
                if returncode != 0:
                    stderr_data = []
                    for line in iter(process.stderr.readline, ''):
                        stderr_data.append(line)
                    stderr = ''.join(stderr_data)
                    if stderr:
                        print("[WARNING] Error executing kubectl command: {0}".format(stderr))
                        results["checks"]["pod_status"]["status"] = "WARNING"
                        results["checks"]["pod_status"]["details"].append("Error checking pod status: {0}".format(stderr))
                        return False
            else:
                # Python 3.x approach
                process = subprocess.Popen(
                    cmd, 
                    shell=True, 
                    stdout=subprocess.PIPE, 
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    bufsize=1  # Line buffered
                )
                
                # Process output one line at a time
                header_processed = False
                for line in iter(process.stdout.readline, ''):
                    line = line.strip()
                    if not line:
                        continue
                        
                    # Skip the header line
                    if not header_processed:
                        header_processed = True
                        continue
                        
                    # Process each pod line individually
                    if "Completed" in line:
                        # Completed pods are normal and expected
                        completed_pod_count += 1
                    else:
                        # Other non-Running states are potential issues
                        problem_pod_count += 1
                        # Only store first few pod details to avoid memory issues
                        if problem_pod_count <= 5:
                            print("  {0}".format(line))
                        elif problem_pod_count == 6:
                            print("  ... and more ...")
                
                # Get the return code
                returncode = process.wait()
                
                # Check if command execution had issues
                if returncode != 0:
                    stderr = process.stderr.read()
                    if stderr:
                        print("[WARNING] Error executing kubectl command: {0}".format(stderr))
                        results["checks"]["pod_status"]["status"] = "WARNING"
                        results["checks"]["pod_status"]["details"].append("Error checking pod status: {0}".format(stderr))
                        return False
        except Exception as e:
            print("[WARNING] Error checking pod status: {0}".format(str(e)))
            results["checks"]["pod_status"]["status"] = "WARNING"
            results["checks"]["pod_status"]["details"].append("Error checking pod status: {0}".format(str(e)))
            return False
    
    # Final result determination
    if problem_pod_count == 0:
        if completed_pod_count > 0:
            print("[PASS] Found {0} pods in Completed state (this is normal)".format(completed_pod_count))
            results["checks"]["pod_status"]["details"] = ["All Pods and Services are in a healthy state"]
        else:
            print("[PASS] All pods are in Running state")
            results["checks"]["pod_status"]["details"] = ["All Pods and Services are in a healthy state"]
    else:
        has_problems = True
        print("[FAIL] Found {0} pods in non-Running/non-Completed state".format(problem_pod_count))
        if not problem_details:  # If we don't have specific details already
            problem_details.append("Found {0} pods in non-Running/non-Completed state".format(problem_pod_count))
    
    # Update final status based on checks
    if has_problems:
        results["checks"]["pod_status"]["status"] = "FAIL"
        # First add ONLY the problem details (without explanation/recommendation)
        results["checks"]["pod_status"]["details"] = list(problem_details)
        
        # Add explanation and recommendation as separate top-level fields
        results["checks"]["pod_status"]["explanation"] = "Pods which are not in a healthy state can cause upgrade issues or failures."
        results["checks"]["pod_status"]["recommendation"] = "Contact Cisco TAC for assistance in remediating the affected pods."
    
    return True


def _check_nd21_pods():
    pods = _read_k8_pods()
    problems = []
    incomplete = not pods
    for pod in pods or []:
        state = pod["STATUS"]
        ready = re.match(r"^(\d+)/(\d+)$", pod["READY"])
        if not pod["NAMESPACE"] or not state:
            incomplete = True
        elif state in ("Succeeded", "Completed"):
            continue
        elif state != "Running" or (ready and int(ready.group(1)) < int(ready.group(2))):
            problems.append("Pod {0}/{1} is {2} ({3} Ready)".format(
                pod["NAMESPACE"], pod["NAME"], state, pod["READY"] or "unknown"))
        elif not ready or int(ready.group(2)) == 0:
            incomplete = True
    if problems:
        return CheckResult.set_fail("pod_status", problems,
            explanation="Pods which are not in a healthy state can cause upgrade issues or failures.",
            recommendation="Contact Cisco TAC for assistance in remediating the affected pods.")
    if incomplete:
        return CheckResult.set_warning("pod_status",
            "Could not verify pod readiness on ND 2.1 from k8-pods or k8-diag/k8-pods-describe")
    return CheckResult.set_pass("pod_status", "All pods in the tech support are healthy or completed")


_ND21_HEALTHY_LINES = {
    "data network is reachable to all nodes",
    "clusterd is healthy",
    "k8s: etcd cluster is ready",
    "k8s: apiserver is reachable",
    "k8s: all nodes are ready",
    "k8s: cluster is healthy",
}


def _check_nd21_health():
    stdout, _, returncode = run_command_unified("acs health -d")
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    issues = [line for line in lines if re.search(
        r"\b(?:not (?:healthy|ready|reachable)|unhealthy|unreachable|failed)\b", line, re.I)]
    if issues:
        return CheckResult.set_fail("system_health", issues,
            explanation="The system is not in a healthy state. Services might be failing or resource usage might be high.",
            recommendation="Contact Cisco TAC for assistance in remediation of system health.")
    if returncode == 0 and _ND21_HEALTHY_LINES.issubset(line.lower() for line in lines):
        return CheckResult.set_pass("system_health", "acs health -d indicates the node is healthy")
    return CheckResult.set_warning("system_health",
        "Could not verify data network, clusterd, and Kubernetes health from acs health -d on ND 2.1")


def check_system_health(tech_file=None):
    """Check overall system health"""
    print_section("Checking System Health on {0}".format(NODE_NAME))
    update_status("running", "Checking system health", 98)

    if get_validation_context().is_nd21():
        return _check_nd21_health()

    # If the orchestrator pre-fetched 'acs health' via SSH (4.1.x local mode), use
    # that as the authoritative source.  It reflects the current state of the node,
    # whereas the acs_health file inside the tech support may be hours or days old.
    if "acs health" in PRELOADED_COMMANDS:
        health_info = PRELOADED_COMMANDS["acs health"]
        print("Using pre-fetched live health data (4.1.x mode)")
    else:
        # Non-4.1.x path: try tech support first, fall back to live command.
        health_info = None

        if tech_file and os.path.exists(tech_file):
            print("Looking for system health information in extracted tech support")

            # Find already extracted health files
            node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
            health_file_paths = [
                "{0}/acs-checks/acs_health".format(node_dir),
                "{0}/acs_health".format(node_dir)
            ]

            health_files = []
            for path in health_file_paths:
                if os.path.exists(path):
                    health_files.append(path)
                    break

            if health_files:
                try:
                    with open(health_files[0], 'r') as f:
                        health_info = f.read()
                    print("Found health information in tech support")
                except Exception as e:
                    print("[WARNING] Error reading health file from tech support: {0}".format(str(e)))
            else:
                # Search more broadly if not found in expected paths
                find_cmd = "find {0} -name 'acs_health' -type f -print".format(shell_quote(node_dir))
                found_files = run_command(find_cmd).strip().split('\n')
                found_files = [f for f in found_files if f]

                if found_files:
                    try:
                        with open(found_files[0], 'r') as f:
                            health_info = f.read()
                        print("Found health information in tech support at {0}".format(found_files[0]))
                    except Exception as e:
                        print("[WARNING] Error reading found health file: {0}".format(str(e)))
                else:
                    print("No health information found in extracted tech support")

        # If we couldn't get health info from tech support, use live command
        if not health_info:
            print("Getting live system health status")
            health_info = run_command("acs health")
    
    # Process health information - same logic for both tech support and live output
    if "All components are healthy" in health_info:
        print("[PASS] System health check: All components are healthy")
        results["checks"]["system_health"]["details"] = ["acs health indicates Node is healthy"]
    elif health_info:
        # Extract non-empty lines from the health info
        health_lines = [line.strip() for line in health_info.strip().split('\n') if line.strip()]
        
        # Filter out common header lines that don't contain useful information
        filtered_lines = []
        for line in health_lines:
            if "===" in line or line == "Status":
                continue
            filtered_lines.append(line)
        
        # If we have any content after filtering, use it as details
        if filtered_lines:
            # Print the actual error output directly instead of "System health issues detected"
            print("[FAIL] System health check found issues:")
            for line in filtered_lines:
                print("  {0}".format(line))
            
            # Set status to FAIL
            results["checks"]["system_health"]["status"] = "FAIL"
            
            # The key change: we'll use just a single detail string for alignment purposes
            # instead of an array of strings
            if filtered_lines:
                # Only use the most critical/relevant line for the first detail
                # Remove the explanation and recommendation from individual node details
                results["checks"]["system_health"]["details"] = [filtered_lines[0]]
                
                # If there are additional lines, we'll add them as separate entries
                if len(filtered_lines) > 1:
                    for line in filtered_lines[1:]:
                        results["checks"]["system_health"]["details"].append(line)
                
                # DON'T add explanation and recommendation here - they will be added 
                # by the main script's report generation function
            else:
                # If no useful content after filtering, just use a generic message
                results["checks"]["system_health"]["details"] = ["System health check failed"]
        else:
            # If no useful content after filtering, just use a generic message
            print("[FAIL] System health check failed but no specific errors found in output")
            results["checks"]["system_health"]["status"] = "FAIL"
            results["checks"]["system_health"]["details"] = ["System health check failed"]
    else:
        print("[WARNING] Could not determine system health")
        results["checks"]["system_health"]["status"] = "WARNING"
        results["checks"]["system_health"]["details"] = ["Could not determine system health"]
    
    # Add explanation and recommendation ONCE at the shared level for all nodes
    if results["checks"]["system_health"]["status"] != "PASS":
        # Add these fields at the top level of the check results, not in the details array
        results["checks"]["system_health"]["explanation"] = "The system is not in a healthy state. Services might be failing or resource usage might be high."
        results["checks"]["system_health"]["recommendation"] = "Contact Cisco TAC for assistance in remediation of system health."
    
    return True

def check_nxos_discovery_service(tech_file):
    """
    Check NXOS Discovery Service status for ndfc-fabric-ndi deployments
    
    This check verifies that the cisco-ndfc k8 app is not stuck in Disable/Processing state,
    which can cause upgrade failures in ND 3.1.1 and later.
    
    Reference: CSCwm97680
    """
    print_section("Checking NXOS Discovery Service on {0}".format(NODE_NAME))
    update_status("running", "Checking NXOS Discovery Service", 98)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("nxos_discovery_service", "CSCwm97680 applies from ND 3.1.1")
    
    # Helper function to set WARNING status with consistent message
    def set_warning_status(reason):
        print("[WARNING] {0}".format(reason))
        CheckResult.set_warning(
            "nxos_discovery_service",
            "Unable to verify NXOS Discovery Service status",
            recommendation="1. Verify at least 10 External Service IPs configured in the Data Network.\n  "
                          "2. Contact Cisco TAC for further verification if required.",
            reference="https://bst.cisco.com/bugsearch/bug/CSCwm97680"
        )
        return False
    
    # Step 1: Check ND version - this check only applies to ND 3.1.1 through 3.x
    if not ctx.nd_version:
        return set_warning_status("acs_version file not found")
    
    # Version check using shared context - not applicable on 4.1.x and later
    if ctx.is_version_applicable(4, 1):
        print("[PASS] ND version {0} >= 4.1 - NXOS Discovery Service check not applicable".format(ctx.nd_version))
        CheckResult.set_pass("nxos_discovery_service", "Version 4.1.x or later, check not applicable")
        return True
    
    if not ctx.is_version_applicable(3, 1, 1):
        print("[PASS] ND version {0} < 3.1.1 - NXOS Discovery Service check not applicable".format(ctx.nd_version))
        CheckResult.set_pass("nxos_discovery_service", "Version below 3.1.1, check not applicable")
        return True
    
    print("ND version {0} >= 3.1.1 - proceeding with NXOS Discovery Service check".format(ctx.nd_version))
    
    # Step 2: Check if this is an ndfc-fabric-ndi deployment (use cached value)
    deployment_mode = ctx.deployment_mode
    
    if not deployment_mode:
        return set_warning_status("desiredDeploymentMode not found in k8-releases.yaml")
    
    # If not ndfc-fabric-ndi deployment, check passes
    if deployment_mode.lower() != "ndfc-fabric-ndi":
        print("[PASS] Deployment mode is '{0}' (not ndfc-fabric-ndi), check not applicable".format(deployment_mode))
        CheckResult.set_pass("nxos_discovery_service", "Deployment Mode is not ndfc-fabric-ndi")
        return True
    
    # Step 2: This is an ndfc-fabric-ndi deployment, check the k8-app file
    print("This is an ndfc-fabric-ndi deployment, checking cisco-ndfc app status...")
    k8_app_files = cache.find_files("k8-diag/kubectl/k8-app")
    
    if not k8_app_files:
        return set_warning_status("k8-app file not found in tech support")
    
    k8_app_file = k8_app_files[0]
    print("Found k8-app: {0}".format(k8_app_file))
    
    # Read k8-app file and look for cisco-ndfc line
    cisco_ndfc_found = False
    admin_state = None
    operstate = None
    
    try:
        with open(k8_app_file, 'r') as f:
            for line in f:
                line_stripped = line.strip()
                
                # Skip header lines and empty lines
                if not line_stripped or line_stripped.startswith("NAME"):
                    continue
                
                # Check for error output (unexpected output case)
                if "command not found" in line_stripped or "Error" in line_stripped:
                    return set_warning_status("Unexpected output in k8-app file: {0}".format(line_stripped))
                
                # Look for lines containing cisco-ndfc (case insensitive)
                if 'cisco-ndfc' in line_stripped.lower():
                    cisco_ndfc_found = True
                    print("Found cisco-ndfc line: {0}".format(line_stripped))
                    
                    # Parse the line - format: NAME ADMIN RUNNING INSTALLSTATE OPERSTATE
                    parts = line_stripped.split()
                    if len(parts) >= 5:
                        admin_state = parts[1]
                        operstate = parts[4]
                        print("Admin State: {0}, OperState: {1}".format(admin_state, operstate))
                        
                        # Check if it's in Disable/Processing state (case insensitive)
                        if admin_state.lower() == 'disable' and operstate.lower() == 'processing':
                            print("[FAIL] cisco-ndfc is in Disable/Processing state")
                            CheckResult.set_fail(
                                "nxos_discovery_service",
                                "NXOS Discovery Service in Disable/Processing state",
                                explanation="During upgrade to 3.1.1 and later, NXOS Discovery Service can enter problematic \n  state under certain conditions and result in subsequent upgrade failures.",
                                recommendation="1. Verify at least 10 External Service IPs configured in the Data Network.\n  2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  3. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation.",
                                reference="https://bst.cisco.com/bugsearch/bug/CSCwm97680"
                            )
                            return False
                    else:
                        print("[WARNING] Unexpected format in k8-app line for cisco-ndfc")
    
    except Exception as e:
        return set_warning_status("Error reading k8-app file: {0}".format(str(e)))
    
    # If we didn't find cisco-ndfc at all in an ndfc-fabric-ndi deployment, that's unexpected
    if not cisco_ndfc_found:
        return set_warning_status("cisco-ndfc app not found in k8-app file for NDI deployment")
    
    # If we got here, cisco-ndfc was found and is in a good state (Enable/Enabled)
    print("[PASS] cisco-ndfc is in a healthy state (Admin: {0}, OperState: {1})".format(admin_state, operstate))
    CheckResult.set_pass("nxos_discovery_service", "cisco-ndfc k8 App in Enabled state")
    return True

def check_backup_failure(tech_file):
    """
    Check for failed or stuck backup jobs in k8-lifecycle.yaml
    
    This check parses k8-lifecycle.yaml and looks for backup jobs per namespace.
    It evaluates the most recent backup job in each namespace and fails if:
    1. Any backup job has status: Failed (CSCwq57968)
    2. Any backup job has status: InProgress (CSCwq57968)
    3. For MSO (cisco-mso namespace): InProgress on versions < 3.2.2f (CSCwm96512)
    
    This check only applies to ND version >= 3.2
    
    References: CSCwq57968, CSCwm96512
    """
    print_section("Checking Backup Job Status on {0}".format(NODE_NAME))
    update_status("running", "Checking Backup Job Status", 99)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("backup_failure_check", "The backup job defects apply from ND 3.2")
    
    # Check ND version applicability (only 3.2.x through 3.x)
    if ctx.is_version_applicable(4, 1):
        print("[PASS] ND version {0} >= 4.1 - Backup Failure check not applicable".format(ctx.nd_version or "unknown"))
        CheckResult.set_pass("backup_failure_check", "Version 4.1.x or later, check not applicable")
        return True
    
    if not ctx.is_version_applicable(3, 2):
        print("[PASS] ND version {0} < 3.2 - Backup Failure check not applicable".format(ctx.nd_version or "unknown"))
        CheckResult.set_pass("backup_failure_check", "Version below 3.2, check not applicable")
        return True
    
    print("ND version {0} >= 3.2 - proceeding with Backup Failure check".format(ctx.nd_version))
    
    # Find k8-lifecycle.yaml file
    lifecycle_files = cache.find_files("k8-diag/kubectl/k8-lifecycle.yaml")
    
    if not lifecycle_files:
        print("[WARNING] k8-lifecycle.yaml file not found in tech support")
        CheckResult.set_warning(
            "backup_failure_check",
            "Unable to verify backup job status",
            recommendation="Contact Cisco TAC for further verification."
        )
        return False
    
    lifecycle_file = lifecycle_files[0]
    print("Found k8-lifecycle.yaml: {0}".format(lifecycle_file))
    
    # Parse the YAML file to extract backup jobs per namespace
    # Structure: items[] -> namespace -> workflows[] -> name: Backup -> status.state.status
    backup_jobs = {}  # namespace -> [(creation_time, status, name)]
    
    try:
        with open(lifecycle_file, 'r') as f:
            content = f.read()
            
        # Parse YAML manually (avoiding yaml library for compatibility)
        # Look for items with "name: Backup" in workflows
        lines = content.split('\n')
        i = 0
        while i < len(lines):
            line = lines[i]
            
            # Look for "- apiVersion: case.cncf.io/v1" (start of a new item)
            if line.strip().startswith('- apiVersion: case.cncf.io/v1'):
                # Parse this item
                namespace = None
                creation_time = None
                lifecycle_name = None
                has_backup_workflow = False
                backup_status = None
                
                # Scan forward to get namespace, creationTimestamp, name, and workflows
                j = i + 1
                indent_level = len(line) - len(line.lstrip())
                
                while j < len(lines):
                    curr_line = lines[j]
                    curr_indent = len(curr_line) - len(curr_line.lstrip())
                    
                    # Stop if we reach the next item (same indent level with "- apiVersion")
                    if curr_indent <= indent_level and curr_line.strip().startswith('- apiVersion:'):
                        break
                    
                    # Extract namespace
                    if 'namespace:' in curr_line and not namespace:
                        namespace = curr_line.split('namespace:')[1].strip()
                    
                    # Extract creationTimestamp
                    if 'creationTimestamp:' in curr_line and not creation_time:
                        creation_time = curr_line.split('creationTimestamp:')[1].strip().strip('"')
                    
                    # Extract lifecycle name (metadata.name) - check if it starts with "backup-"
                    if curr_line.strip().startswith('name:') and not lifecycle_name and 'metadata' in '\n'.join(lines[max(0, j-10):j]):
                        potential_name = curr_line.split('name:')[1].strip()
                        if potential_name.startswith('backup-'):
                            lifecycle_name = potential_name
                            # If lifecycle name is a backup job, we can assume it has a Backup workflow
                            has_backup_workflow = True
                    
                    # If we have a backup workflow, look for status fields
                    # We want the LAST "status:" field that has value Completed/Failed/InProgress
                    if has_backup_workflow and 'status:' in curr_line:
                        potential_status = curr_line.split('status:')[1].strip()
                        # Only update if it's one of our target statuses
                        if potential_status in ['Completed', 'Failed', 'InProgress']:
                            backup_status = potential_status
                    
                    j += 1
                
                # If we found a backup workflow with all required info, store it
                if namespace and has_backup_workflow and creation_time and backup_status:
                    if namespace not in backup_jobs:
                        backup_jobs[namespace] = []
                    backup_jobs[namespace].append((creation_time, backup_status, lifecycle_name))
                    print("Found backup job in namespace {0}: {1} (status: {2})".format(
                        namespace, lifecycle_name, backup_status))
                
                i = j
            else:
                i += 1
    
    except Exception as e:
        print("[WARNING] Error parsing k8-lifecycle.yaml: {0}".format(str(e)))
        CheckResult.set_warning(
            "backup_failure_check",
            "Unable to verify backup job status: {0}".format(str(e)),
            recommendation="Contact Cisco TAC for further verification."
        )
        return False
    
    # Check if we found any backup jobs
    if not backup_jobs:
        print("[PASS] No backup jobs found in k8-lifecycle.yaml")
        CheckResult.set_pass("backup_failure_check", "No backup jobs found")
        return True
    
    # Evaluate each namespace's most recent backup job
    failed_namespaces = []
    inprogress_namespaces = []
    
    for namespace, jobs in backup_jobs.items():
        # Sort by creation time (most recent first)
        jobs_sorted = sorted(jobs, key=lambda x: x[0], reverse=True)
        most_recent = jobs_sorted[0]
        creation_time, status, name = most_recent
        
        print("Namespace {0}: Most recent backup '{1}' has status '{2}'".format(
            namespace, name, status))
        
        # Check for Failed status
        if status == 'Failed':
            failed_namespaces.append(namespace)
            print("[FAIL] Namespace {0} has failed backup job".format(namespace))
        
        # Check for InProgress status
        elif status == 'InProgress':
            inprogress_namespaces.append(namespace)
            print("[FAIL] Namespace {0} has backup job stuck in InProgress".format(namespace))
    
    # Generate results based on findings
    if failed_namespaces or inprogress_namespaces:
        details = []
        
        if failed_namespaces:
            details.append("Failed backup jobs found in: {0}".format(", ".join(failed_namespaces)))
        
        if inprogress_namespaces:
            # Check if any InProgress is MSO and if version < 3.2.2f
            mso_inprogress = 'cisco-mso' in inprogress_namespaces
            if mso_inprogress and ctx.nd_version:
                details.append("MSO backup job stuck in InProgress state (CSCwm96512)")
            
            details.append("Backup jobs stuck in InProgress: {0}".format(", ".join(inprogress_namespaces)))
        
        CheckResult.set_fail(
            "backup_failure_check",
            details,
            explanation="Backup jobs in Failed or InProgress state can cause upgrade failures. \n"
                       "  These jobs must be resolved before proceeding with upgrade.",
            recommendation="1. Generate a new backup job and confirm completion success.\n  "
                           "2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                           "3. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation.",
            reference="https://bst.cisco.com/bugsearch/bug/CSCwq57968"
        )
        
        return False
    
    # All backup jobs are in Completed state
    print("[PASS] All backup jobs completed successfully")
    CheckResult.set_pass("backup_failure_check", "All backup jobs completed successfully")
    return True

def ping(host):
    """Ping a host and return True if successful. Works with both IPv4 and IPv6."""
    # In 4.1.x local mode the orchestrator pre-fetches each 'ping [-6] -c 3 <ip>' result
    # from the real ND node via SSH.  Use that instead of pinging from localhost.
    # Detect IPv6 address so we can use the -6 flag, which ensures the correct
    # ping binary/socket family is selected on platforms where 'ping' is IPv4-only.
    is_ipv6 = ":" in host
    if is_ipv6:
        preloaded_key = "ping -6 -c 3 {0}".format(host)
    else:
        preloaded_key = "ping -c 3 {0}".format(host)
    if preloaded_key in PRELOADED_COMMANDS:
        output = PRELOADED_COMMANDS[preloaded_key]
        return "0% packet loss" in output or "0.0% packet loss" in output

    try:
        if is_ipv6:
            cmd = "ping -6 -c 3 {0}".format(host)
        else:
            cmd = "ping -c 3 {0}".format(host)
        
        if sys.version_info[0] < 3:
            # Python 2.7 approach
            output = subprocess.check_output(
                cmd,
                shell=True,
                stderr=subprocess.STDOUT
            )
            # Convert bytes to string if needed
            if isinstance(output, bytes):
                output = output.decode('utf-8', errors='replace')
        else:
            # Python 3.x approach
            output = subprocess.check_output(
                cmd,
                shell=True,
                stderr=subprocess.STDOUT,
                universal_newlines=True
            )
            
        return "0% packet loss" in output or "0.0% packet loss" in output
    except subprocess.CalledProcessError:
        return False
    except Exception as e:
        print("[ERROR] Ping reachability check failed: {0}".format(str(e)))
        return False

def _read_nd21_nameservers():
    for path in _find_exact("clusterd/clusterctl"):
        try:
            with open(path, "rb") as stream:
                for line in stream:
                    cells = line.decode("utf-8", "replace").replace(u"│", "|").split("|")
                    if len(cells) >= 4 and cells[1].strip() == "NameServers":
                        match = re.match(r"^\[(.*)\]$", cells[2].strip())
                        if match:
                            return match.group(1).split()
        except IOError:
            continue
    return None


def check_nameserver_duplicates(tech_file):
    """
    Check for duplicate nameservers in acs_system_config
    
    Validates that all nameservers configured in the Nexus Dashboard are unique.
    Duplicate nameserver entries can cause upgrade failures.
    """
    print_section("Checking for Duplicate Nameservers on {0}".format(NODE_NAME))
    update_status("running", "Checking nameserver configuration", 93)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context cache
    ctx = get_validation_context()
    cache = ctx.cache
    
    # Find acs_system_config file
    config_pattern = "acs-checks/acs_system_config"
    config_files = cache.find_files(config_pattern)
    
    # Also try wildcard pattern in case file is in subdirectories
    if not config_files:
        wildcard_patterns = [
            "*/acs-checks/acs_system_config",
            "**/acs_system_config"
        ]
        for pattern in wildcard_patterns:
            config_files = cache.find_files(pattern)
            if config_files:
                break
    
    legacy = not config_files and ctx.is_nd21()
    if not config_files and not legacy:
        print("[WARNING] acs_system_config file not found in tech support")
        results["checks"]["nameserver_duplicate_check"]["status"] = "WARNING"
        results["checks"]["nameserver_duplicate_check"]["details"] = [
            "Could not locate acs_system_config file in tech support"
        ]
        return False
    
    try:
        if legacy:
            nameservers = _read_nd21_nameservers()
            if nameservers is None:
                return CheckResult.set_warning("nameserver_duplicate_check",
                    "Could not verify NameServers on ND 2.1 from clusterd/clusterctl")
            if not nameservers:
                return CheckResult.set_pass("nameserver_duplicate_check", "No nameservers configured")
        else:
            config_file = config_files[0]
            print("Parsing acs_system_config: {0}".format(os.path.basename(config_file)))
            with open(config_file, 'r') as f:
                content = f.read()

            # Parse the nameServers list.
            # Prefer PyYAML when available; fall back to a simple line scanner for
            # environments where the script runs locally (4.1.x mode) and PyYAML is
            # not installed on the admin machine.
            # The fallback is safe because acs_system_config is a flat, fixed-format
            # file — the nameServers block is a plain YAML sequence with no nesting,
            # anchors, or multi-line scalars, so a line scanner is fully correct.
            if yaml is not None:
                config_data = yaml.safe_load(content)
                nameservers = config_data.get('nameServers') if config_data else None
            else:
                print("[INFO] PyYAML not available; using built-in line scanner for acs_system_config")
                nameservers = []
                in_nameservers = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped == 'nameServers:':
                        in_nameservers = True
                        continue
                    if in_nameservers:
                        # A YAML list item under nameServers starts with '- '
                        if stripped.startswith('- '):
                            value = stripped[2:].strip()
                            if value:
                                nameservers.append(value)
                        elif stripped and not stripped.startswith('#'):
                            # Any non-empty, non-comment line that is not a list item
                            # signals the start of the next top-level key
                            break
                if not nameservers:
                    nameservers = None

        if not nameservers:
            print("[WARNING] No nameServers section found in acs_system_config")
            results["checks"]["nameserver_duplicate_check"]["status"] = "WARNING"
            results["checks"]["nameserver_duplicate_check"]["details"] = [
                "No nameServers configuration found in acs_system_config"
            ]
            return False

        if not isinstance(nameservers, list):
            print("[WARNING] nameServers is empty or not a list")
            results["checks"]["nameserver_duplicate_check"]["status"] = "WARNING"
            results["checks"]["nameserver_duplicate_check"]["details"] = [
                "nameServers configuration is empty or invalid"
            ]
            return False
        
        print("Found {0} nameserver(s) configured: {1}".format(len(nameservers), ", ".join(str(ns) for ns in nameservers)))
        
        # Check for duplicates
        seen = set()
        duplicates = set()
        for ns in nameservers:
            ns_str = str(ns).strip()
            if ns_str in seen:
                duplicates.add(ns_str)
            seen.add(ns_str)
        
        if duplicates:
            # Found duplicates - FAIL
            print("[FAIL] Duplicate nameservers found: {0}".format(", ".join(duplicates)))
            results["checks"]["nameserver_duplicate_check"]["status"] = "FAIL"
            results["checks"]["nameserver_duplicate_check"]["details"] = [
                "Duplicate nameservers found: {0}".format(", ".join(duplicates))
            ]
            results["checks"]["nameserver_duplicate_check"]["explanation"] = (
                "Duplicate nameserver configuration will result in upgrade failure."
            )
            # Multi-line recommendation for better readability
            results["checks"]["nameserver_duplicate_check"]["recommendation"] = (
                "1. Remove the duplicated nameserver and confirm only unique nameservers exist.\n  "
                "2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                "3. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation."
            )
            return False
        else:
            # No duplicates - PASS
            print("[PASS] No duplicate nameservers found")
            results["checks"]["nameserver_duplicate_check"]["status"] = "PASS"
            results["checks"]["nameserver_duplicate_check"]["details"] = [
                "No duplicate nameservers found"
            ]
            return True
    
    except yaml.YAMLError as e:
        print("[ERROR] Failed to parse acs_system_config YAML: {0}".format(str(e)))
        results["checks"]["nameserver_duplicate_check"]["status"] = "WARNING"
        results["checks"]["nameserver_duplicate_check"]["details"] = [
            "Failed to parse acs_system_config: {0}".format(str(e))
        ]
        return False
    except Exception as e:
        print("[ERROR] Error checking nameserver duplicates: {0}".format(str(e)))
        results["checks"]["nameserver_duplicate_check"]["status"] = "WARNING"
        results["checks"]["nameserver_duplicate_check"]["details"] = [
            "Error checking nameserver configuration: {0}".format(str(e))
        ]
        return False

def check_legacy_ndi_elasticsearch(tech_file):
    """
    Check for Legacy NDI ElasticSearch volumes (CSCwr43810)
    
    If NDI was deployed before version 2.2.x, ElasticSearch volumes can fail to 
    migrate to new OpenSearch format. This problematic volume will cause upgrade 
    to 4.1 and later to fail.
    
    NOTE: This check is bypassed for ND 4.1 and later versions, as any upgrade
    to 4.1+ would have required this issue to be resolved.
    
    This check:
    1. Verifies ND version is 3.2 or later but less than 4.1
    2. Checks if desiredDeploymentMode contains "ndi" (if yes, skip check)
    3. Searches for "elasticsearch.nir" string in lvm-lvs output
    
    Reference: CSCwr43810
    """
    print_section("Checking for Legacy NDI ElasticSearch on {0}".format(NODE_NAME))
    update_status("running", "Checking Legacy NDI ElasticSearch", 99)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("legacy_ndi_elasticsearch_check",
            "CSCwr43810 checks for the ND 3.2 to 4.1+ migration")
    
    # Check ND version - bypass check for 4.1 and later
    # Rationale: If the system is already on 4.1+, it means the upgrade to 4.1 
    # succeeded, which would have required this issue to be resolved
    if ctx.nd_version and ctx.is_version_applicable(4, 1):
        print("[PASS] ND version {0} >= 4.1 - Legacy NDI ElasticSearch check bypassed".format(ctx.nd_version))
        print("       (System already on 4.1+ means upgrade succeeded and issue was resolved)")
        CheckResult.set_pass(
            "legacy_ndi_elasticsearch_check",
            "Check bypassed for ND 4.1 and later (upgrade to 4.1+ requires issue resolution)"
        )
        return True
    
    # Helper function to set WARNING status with consistent message
    def set_warning_status():
        print("[WARNING] Unable to validate NDI ElasticSearch LVM")
        results["checks"]["legacy_ndi_elasticsearch_check"]["status"] = "WARNING"
        results["checks"]["legacy_ndi_elasticsearch_check"]["details"] = [
            "Unable to validate NDI ElasticSearch LVM"
        ]
        return False
    
    # Step 1: Check ND version - this check only applies to ND 3.2 and later
    version_files = cache.find_files("acs-checks/acs_version")
    if not version_files:
        return set_warning_status()
    
    version_file = version_files[0]
    nd_version = None
    try:
        with open(version_file, 'r') as f:
            version_line = f.read().strip()
            # Extract version (e.g., "Nexus Dashboard 3.2.1e" -> "3.2.1e")
            if "Nexus Dashboard" in version_line:
                nd_version = version_line.split("Nexus Dashboard")[1].strip()
            else:
                nd_version = version_line
            print("ND Version: {0}".format(nd_version))
    except Exception as e:
        print("[WARNING] Error reading version file: {0}".format(str(e)))
        return set_warning_status()
    
    # Parse version to check if < 3.2
    if nd_version:
        try:
            version_parts = nd_version.split('.')
            if len(version_parts) >= 2:
                major = int(version_parts[0])
                minor = int(version_parts[1])
                
                # Check if version < 3.2
                if major < 3 or (major == 3 and minor < 2):
                    print("[PASS] ND version {0} < 3.2 - Legacy NDI ElasticSearch check not applicable".format(nd_version))
                    results["checks"]["legacy_ndi_elasticsearch_check"]["status"] = "PASS"
                    results["checks"]["legacy_ndi_elasticsearch_check"]["details"] = [
                        "Version below 3.2, check not applicable"
                    ]
                    return True
                else:
                    print("ND version {0} >= 3.2 - proceeding with Legacy NDI ElasticSearch check".format(nd_version))
        except (ValueError, IndexError) as e:
            print("[WARNING] Could not parse version for version check: {0}".format(str(e)))
            # If we can't parse the version, continue with the check to be safe
    
    # Step 2: Check k8-releases.yaml for desiredDeploymentMode
    k8_releases_files = cache.find_files("k8-diag/kubectl/k8-releases.yaml")
    
    if not k8_releases_files:
        print("[WARNING] k8-releases.yaml file not found in tech support")
        return set_warning_status()
    
    k8_releases_file = k8_releases_files[0]
    print("Found k8-releases.yaml: {0}".format(k8_releases_file))
    
    # Read the file and check for desiredDeploymentMode
    deployment_mode = None
    try:
        with open(k8_releases_file, 'r') as f:
            for line in f:
                if 'desiredDeploymentMode' in line:
                    # Extract the value after the colon
                    parts = line.split(':', 1)
                    if len(parts) == 2:
                        deployment_mode = parts[1].strip()
                        print("Found desiredDeploymentMode: {0}".format(deployment_mode))
                        break
    except Exception as e:
        print("[WARNING] Error reading k8-releases.yaml: {0}".format(str(e)))
        return set_warning_status()
    
    # Check if we found deployment mode
    if not deployment_mode:
        print("[WARNING] desiredDeploymentMode not found in k8-releases.yaml")
        return set_warning_status()
    
    # Step 1a: If deployment mode contains "ndi", check is not applicable
    if "ndi" in deployment_mode.lower():
        print("[PASS] Deployment mode contains NDI ({0}), check not applicable".format(deployment_mode))
        results["checks"]["legacy_ndi_elasticsearch_check"]["status"] = "PASS"
        results["checks"]["legacy_ndi_elasticsearch_check"]["details"] = [
            "Deployment mode contains NDI, check not applicable"
        ]
        return True
    
    # Step 2: Check lvm-lvs for elasticsearch.nir
    print("Deployment mode '{0}' does not contain 'ndi', checking lvm-lvs...".format(deployment_mode))
    lvm_lvs_files = cache.find_files("lvm-lvs")
    
    if not lvm_lvs_files:
        print("[WARNING] lvm-lvs file not found in tech support")
        return set_warning_status()
    
    lvm_lvs_file = lvm_lvs_files[0]
    print("Found lvm-lvs: {0}".format(lvm_lvs_file))
    
    # Search for "elasticsearch.nir" in the file (flexible detection)
    elasticsearch_nir_found = False
    try:
        with open(lvm_lvs_file, 'r') as f:
            for line in f:
                if "elasticsearch.nir" in line:
                    elasticsearch_nir_found = True
                    print("Found 'elasticsearch.nir' in lvm-lvs: {0}".format(line.strip()))
                    break
    except Exception as e:
        print("[WARNING] Error reading lvm-lvs file: {0}".format(str(e)))
        return set_warning_status()
    
    # Step 2a: If elasticsearch.nir is detected, this is a FAIL
    if elasticsearch_nir_found:
        print("[FAIL] Legacy NDI ElasticSearch volume detected")
        CheckResult.set_fail(
            "legacy_ndi_elasticsearch_check",
            "Legacy NDI ElasticSearch volume detected",
            explanation="If NDI was deployed before version 2.2.x, ElasticSearch volumes can fail to migrate to new OpenSearch format.\n"
                       "  This problematic volume will cause upgrade to 4.1 and later to fail.",
            recommendation="Contact Cisco TAC for help in remediation before proceeding with upgrade.",
            reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwr43810"
        )
        return False
    
    # Step 2b: No elasticsearch.nir found, this is a PASS
    print("[PASS] No Legacy NDI ElasticSearch volume detected")
    CheckResult.set_pass("legacy_ndi_elasticsearch_check", "No Legacy NDI ElasticSearch volume detected")
    return True

def check_ntp_authentication(tech_file):
    """
    Check for NTP Authentication enabled on remote NTP servers (CSCwr97181)
    
    If NTP authentication is configured on the remote NTP server, upgrade from
    3.2.x to 4.1 or later will fail.
    
    This check:
    1. Verifies ND version is 3.2.x only (if not, check is not applicable)
    2. Reads the network-diag/ntpq-peers file
    3. Parses the auth column in the top table
    4. If any entry contains "yes" or "ok", the check fails
    5. If all entries contain "no" or "none", the check passes
    
    Reference: CSCwr97181
    """
    print_section("Checking NTP Authentication on {0}".format(NODE_NAME))
    update_status("running", "Checking NTP Authentication", 95)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("ntp_auth_check", "CSCwr97181 applies to upgrades from ND 3.2.x")
    
    # Check ND version - this check only applies to ND 3.2.x
    if not ctx.nd_version:
        return CheckResult.set_warning("ntp_auth_check", "Unable to determine ND version")
    
    # Version check using shared context - only run on 3.2.x
    if not ctx.is_version_applicable(3, 2):
        print("[PASS] ND version {0} < 3.2 - NTP Authentication check not applicable".format(ctx.nd_version))
        return CheckResult.set_pass("ntp_auth_check", "Version below 3.2, check not applicable")
    
    # Check if version >= 4.0 - this check only applies to 3.2.x
    if ctx.is_version_applicable(4, 0):
        print("[PASS] ND version {0} >= 4.0 - NTP Authentication check not applicable".format(ctx.nd_version))
        return CheckResult.set_pass("ntp_auth_check", "Version 4.0 and later, check not applicable")
    
    print("ND version {0} is 3.2.x - proceeding with NTP Authentication check".format(ctx.nd_version))
    
    # Step 2: Find ntpq-peers file
    ntpq_pattern = "network-diag/ntpq-peers"
    ntpq_files = cache.find_files(ntpq_pattern)
    
    # Also try wildcard pattern in case file is in subdirectories
    if not ntpq_files:
        wildcard_patterns = [
            "*/network-diag/ntpq-peers",
            "**/ntpq-peers"
        ]
        for pattern in wildcard_patterns:
            ntpq_files = cache.find_files(pattern)
            if ntpq_files:
                break
    
    if not ntpq_files:
        print("[WARNING] ntpq-peers file not found in tech support")
        return CheckResult.set_warning("ntp_auth_check", "ntpq-peers file not found in the tech support")
    
    # Use the first found ntpq-peers file
    ntpq_file = ntpq_files[0]
    print("Parsing ntpq-peers: {0}".format(os.path.basename(ntpq_file)))
    
    try:
        # Read the file
        with open(ntpq_file, 'r') as f:
            content = f.read()
        
        # Split into lines
        lines = content.strip().split('\n')
        
        if len(lines) < 3:
            print("[WARNING] ntpq-peers file is too short or malformed")
            results["checks"]["ntp_auth_check"]["status"] = "WARNING"
            results["checks"]["ntp_auth_check"]["details"] = [
                "ntpq-peers file appears to be malformed or empty"
            ]
            return False
        
        # Find the header line (should contain 'ind assid status conf reach auth condition')
        header_idx = -1
        for i, line in enumerate(lines):
            if 'auth' in line.lower() and 'condition' in line.lower():
                header_idx = i
                break
        
        if header_idx == -1:
            print("[WARNING] Could not find header line with 'auth' column in ntpq-peers")
            return CheckResult.set_warning("ntp_auth_check", "Could not parse ntpq-peers file - header line not found")
        
        # Find the separator line (should be all '=' characters)
        separator_idx = -1
        for i in range(header_idx + 1, len(lines)):
            if lines[i].strip().startswith('==='):
                separator_idx = i
                break
        
        if separator_idx == -1:
            print("[WARNING] Could not find separator line in ntpq-peers")
            return CheckResult.set_warning("ntp_auth_check", "Could not parse ntpq-peers file - separator line not found")
        
        # Parse the header to find auth column position
        header = lines[header_idx]
        header_parts = header.split()
        
        try:
            auth_col_idx = header_parts.index('auth')
        except ValueError:
            print("[WARNING] 'auth' column not found in header")
            return CheckResult.set_warning("ntp_auth_check", "Could not locate 'auth' column in ntpq-peers header")
        
        # Extract the top table (between separator and empty line or second table)
        top_table_lines = []
        top_table_start = separator_idx + 1
        top_table_end = len(lines)
        
        # Find where the top table ends (empty line or next table starts)
        for i in range(top_table_start, len(lines)):
            line = lines[i].strip()
            if not line or line.startswith('remote') or line.startswith('==='):
                top_table_end = i
                break
            top_table_lines.append(lines[i])
        
        if not top_table_lines:
            print("[WARNING] No NTP peer data found in ntpq-peers")
            return CheckResult.set_warning("ntp_auth_check", "No NTP peer data found in ntpq-peers file")
        
        # Check auth column for each data line and track indices with auth enabled
        auth_enabled = False
        auth_enabled_indices = []  # Track which indices (0-based) have auth enabled
        
        for idx, line in enumerate(top_table_lines):
            parts = line.split()
            if len(parts) > auth_col_idx:
                auth_value = parts[auth_col_idx].lower()
                # Check for "yes" or "ok" (both indicate authentication is enabled/working)
                if auth_value in ['yes', 'ok']:
                    auth_enabled = True
                    auth_enabled_indices.append(idx)
        
        if auth_enabled:
            # FAIL - NTP authentication is enabled
            print("[FAIL] NTP Authentication is ENABLED")
            results["checks"]["ntp_auth_check"]["status"] = "FAIL"
            
            # Now find the bottom table (remote IPs table)
            bottom_table_header_idx = -1
            bottom_table_separator_idx = -1
            bottom_table_lines = []
            
            # Find the bottom table header (contains "remote")
            for i in range(top_table_end, len(lines)):
                if 'remote' in lines[i].lower() and 'refid' in lines[i].lower():
                    bottom_table_header_idx = i
                    break
            
            if bottom_table_header_idx != -1:
                # Find the separator for bottom table
                for i in range(bottom_table_header_idx + 1, len(lines)):
                    if lines[i].strip().startswith('==='):
                        bottom_table_separator_idx = i
                        break
                
                # Extract bottom table data lines
                if bottom_table_separator_idx != -1:
                    for i in range(bottom_table_separator_idx + 1, len(lines)):
                        line = lines[i].strip()
                        if not line:
                            break
                        bottom_table_lines.append(lines[i])
            
            # Build details with matching bottom table entries
            details = ["NTP Authentication is ENABLED"]
            details.append("")
            
            # If we successfully parsed the bottom table, show only matching entries
            if bottom_table_lines and len(bottom_table_lines) >= len(top_table_lines):
                details.append("NTP Servers with authentication enabled:")
                if bottom_table_header_idx != -1 and bottom_table_separator_idx != -1:
                    details.append(lines[bottom_table_header_idx])
                    details.append(lines[bottom_table_separator_idx])
                
                # Add only the bottom table entries that correspond to auth-enabled top table entries
                for idx in auth_enabled_indices:
                    if idx < len(bottom_table_lines):
                        details.append(bottom_table_lines[idx])
            else:
                # Fallback: if we can't parse bottom table, show the full top table
                details.append("NTP Peers with authentication enabled:")
                details.append(lines[header_idx])
                details.append(lines[separator_idx])
                for idx in auth_enabled_indices:
                    if idx < len(top_table_lines):
                        details.append(top_table_lines[idx])
            
            return CheckResult.set_fail(
                "ntp_auth_check",
                details,
                explanation="Due to a defect, if a configured NTP server has authentication enabled\n  "
                           "upgrade from Nexus Dashboard 3.2.x to Version 4.1 will fail.\n\n" \
                           "Note: This check only applies to 3.2.x versions. If destination version is 4.2 or later, authentication will not cause issues.",
                recommendation="Remove authentication requirements from the identified NTP servers,\n  "
                              "then rerun the ND Pre-upgrade Validation script to confirm this check passes.\n  "
                              "Alternatively, you can run the command `acs ntp` and confirm the \"auth\" column reports \"none\".",
                reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwr97181"
            )
        else:
            # PASS - NTP authentication not enabled
            print("[PASS] NTP Authentication not enabled")
            return CheckResult.set_pass("ntp_auth_check", "NTP Authentication not enabled")
    
    except Exception as e:
        print("[ERROR] Error checking NTP authentication: {0}".format(str(e)))
        return CheckResult.set_warning("ntp_auth_check", "Error checking NTP authentication: {0}".format(str(e)))

def check_ping_reachability():
    """Check if nodes can ping each other"""
    print_section("Checking Node Reachability on {0}".format(NODE_NAME))
    update_status("running", "Checking node reachability", 92)
    
    ctx = get_validation_context()
    node_ips = []
    missing_ips = []
    if ctx.is_nd21():
        nodes = _nd21_nodes(ctx)
        if not nodes or not any(_nd21_is_self(node) for node in nodes):
            return CheckResult.set_warning("ping_check",
                "Could not verify peer addresses on ND 2.1 from acs cluster all or clusterd node lists")
        for node in nodes:
            if _nd21_is_self(node):
                continue
            for network, ip_type in (("DataNetwork", "data"), ("MgmtNetwork", "mgmt")):
                address = node.get(network + " IfaceIP") or node.get(network + " Subnet") or ""
                address = address.split("/", 1)[0]
                try:
                    _, _, _, numeric_address = _socket_network(address + "/0")
                except (socket.error, ValueError):
                    numeric_address = 0
                if not numeric_address:
                    missing_ips.append("{0} ({1})".format(node["Name"], ip_type))
                else:
                    node_ips.append((node["Name"], address, ip_type))
        output = ""
    else:
        output = acs_show_nodes()

    if not ctx.is_nd21() and not output:
        print("[WARNING] Could not retrieve node information")
        return CheckResult.set_warning("ping_check", "Could not retrieve node information")
    
    # Debug: print first few lines
    lines = output.strip().split('\n')
    if len(lines) > 0:
        print("[DEBUG] ping_check - First line: {0}".format(repr(lines[0][:60])))
        if len(lines) > 3:
            print("[DEBUG] ping_check - Fourth line: {0}".format(repr(lines[3][:60])))
            if lines[3]:
                print("[DEBUG] First char code: {0}".format(ord(lines[3][0])))
    
    for line in output.strip().split('\n'):
        # Skip header line
        if "NAME (*=SELF)" in line:
            continue
        
        # Skip table border lines
        stripped = line.strip()
        if stripped:
            is_border = True
            for c in stripped:
                char_code = ord(c)
                if char_code not in [43, 45, 124, 166] and not (9474 <= char_code <= 9532):
                    is_border = False
                    break
            if is_border:
                continue
        
        # Skip horizontal separator lines
        if '----------' in line:
            continue
        
        # Check for delimiter by character code
        delimiter = None
        for c in line:
            if ord(c) in [9474, 166]:  # │ or ¦
                delimiter = c
                break
        if not delimiter:
            continue
            
        parts = [p.strip() for p in line.split(delimiter) if p.strip()]
        if not parts or len(parts) < 6:  # Need at least name, data and mgmt IPs
            continue
        
        # Skip lines that are all dashes (separator between nodes)
        if parts and all(all(c == '-' for c in p) for p in parts):
            continue
            
        # Get node name and clean it up
        node_name = parts[0].replace('*', '').strip()
        
        # Skip empty lines or blank name fields
        if not node_name or node_name == NODE_NAME:
            continue
            
        # Get data and management IPs - may be in different positions based on output format
        data_ip = None
        mgmt_ip = None
        
        # In most formats, data IP is in position 4, mgmt IP in position 5
        if len(parts) >= 6:
            data_ip = parts[4].strip()
            mgmt_ip = parts[5].strip()
        
        # Add valid IPs to the list (remove subnet masks if present)
        if data_ip and data_ip not in ("::/0", "0.0.0.0/0", "0.0.0.0") and not data_ip.startswith('-'):
            if '/' in data_ip:
                data_ip = data_ip.split('/')[0]
            node_ips.append((node_name, data_ip, "data"))
            
        if mgmt_ip and mgmt_ip not in ("::/0", "0.0.0.0/0", "0.0.0.0") and not mgmt_ip.startswith('-'):
            if '/' in mgmt_ip:
                mgmt_ip = mgmt_ip.split('/')[0]
            node_ips.append((node_name, mgmt_ip, "mgmt"))
    
    # Try to ping each IP
    failed_pings = []
    
    for node_name, ip, ip_type in node_ips:
        print("Pinging {0} ({1}): {2}...".format(node_name, ip_type, ip))
        if ping(ip):
            print("  [PASS] {0} ({1}) is reachable".format(node_name, ip_type))
        else:
            failed_ping = "Cannot ping {0} ({1}): {2}".format(node_name, ip_type, ip)
            print("  [FAIL] {0}".format(failed_ping))
            failed_pings.append(failed_ping)
    
    # Set final status based on results
    if failed_pings:
        # Add explanation and recommendation to details
        details = list(failed_pings)
        details.append("")
        details.append("Explanation:")
        details.append("Network reachability must be in place between Nexus Dashboard nodes to ensure a successful upgrade.")
        details.append("")
        details.append("Recommendation:")
        details.append("Debug connectivity issues between any affected nodes and contact Cisco TAC for assistance if required.")
        
        CheckResult.set_fail("ping_check", details)
    elif missing_ips:
        CheckResult.set_warning("ping_check",
            "Could not verify peer reachability on ND 2.1. Missing IPs for {0}".format(", ".join(missing_ips)))
    else:
        print("[PASS] All nodes are reachable")
        CheckResult.set_pass("ping_check", "Node can ping all mgmt and data ips in the cluster")

###############################################################
# Signature Checks
###############################################################

@robust_check("certificate_check")
def check_CA_CSCwm35992(tech_file):
    """OPTIMIZED: CA certificate bug check using file cache and streaming processing"""
    print_section("Checking CA Certificate Bug (CSCwm35992) - Optimized on {0}".format(NODE_NAME))
    update_status("running", "Optimized CA certificate bug check", 95)
    
    # Version check - not applicable on 4.1.x and later
    ctx = get_validation_context()
    if ctx.nd_version and ctx.is_version_applicable(4, 1):
        print("[PASS] ND version {0} >= 4.1 - CA Certificate Bug check not applicable".format(ctx.nd_version))
        CheckResult.set_pass("certificate_check", "Version 4.1.x or later, check not applicable")
        return True
    
    search_string = "a valid config key must consist of alphanumeric characters"
    matches = []
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    files_found = False
    
    # Helper function to set WARNING status with consistent message
    def set_warning_status(reason, details_msg):
        print("[WARNING] {0}".format(reason))
        results["checks"]["certificate_check"]["status"] = "WARNING"
        results["checks"]["certificate_check"]["details"] = [details_msg]
        results["checks"]["certificate_check"]["explanation"] = "Certificate names with spaces are not supported."
        results["checks"]["certificate_check"]["recommendation"] = (
            "1. If any CA certificate has been added under Admin > Security > Certificate Authorities\n"
            "     verify that there are no spaces in the name.\n"
            "     If there are spaces in the name, re-add it using a name that does not contain spaces.\n"
            "  2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n"
            "  3. If further clarification is required, contact Cisco TAC for assistance in verification/remediation."
        )
        results["checks"]["certificate_check"]["reference"] = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwm35992"
        return False
    
    # Use file cache instead of find command - 60% faster than repeated find calls
    cache = get_file_cache()
    sm_log_files = cache.find_files("sm.log*")
    
    # Also check for SM log files in subdirectories
    sm_path_files = cache.find_files("*/sm/sm.log*")
    sm_log_files.extend(sm_path_files)
    
    if ctx.is_nd21():
        matches, complete = _search_nd21_logs(sm_log_files, search_string)
        if not matches and not complete:
            return set_warning_status(
                "Could not read SM logs on ND 2.1",
                "Could not verify the CA certificate name check on ND 2.1 without readable SM logs")
        files_found = complete
    elif sm_log_files:
        files_found = True
        print("Found {0} SM log files in extracted tech support".format(len(sm_log_files)))
        
        # Use a single unified command to search all SM log files at once
        # This is more efficient than searching each file individually
        quoted_node_dir = shell_quote(node_dir)
        search_cmd = "zgrep '{0}' {1}/logs/k8_infra/sm/sm.log*.gz 2>/dev/null || zgrep '{0}' {1}/logs/k8_infra/sm/sm.log* 2>/dev/null || echo 'No matches found'".format(search_string, quoted_node_dir)
        print("Searching all SM log files with unified command")
        output = run_command(search_cmd)
        
        if output and "No matches found" not in output and search_string in output:
            matches = output.strip().split('\n')
            print("Found {0} matches in SM log files".format(len(matches)))
    else:
        # Verify if SM directories exist but have no log files
        find_sm_dirs_cmd = "find {0} -type d -path '*/sm' -print".format(shell_quote(node_dir))
        sm_dirs = run_command(find_sm_dirs_cmd).strip().split("\n")
        sm_dirs = [d for d in sm_dirs if d]
        
        if sm_dirs:
            files_found = True
            return set_warning_status(
                "Logs directory exists but contains no SM logs",
                "Found SM directories but no log files to analyze"
            )
        else:
            # Verify if tech support was properly extracted by checking for common directories
            if os.path.exists("{0}/logs".format(node_dir)) or os.path.exists("{0}/logs/k8_infra".format(node_dir)):
                files_found = True
                return set_warning_status(
                    "Logs directory exists but contains no SM directories or logs",
                    "Found logs directory but no SM log files"
                )
            else:
                # Verify if tech support was properly extracted at all
                common_dirs = ["systeminfo", "logs", "k8-diag", "storage-diag"]
                extracted_dirs = []
                for d in common_dirs:
                    if os.path.exists("{0}/{1}".format(node_dir, d)):
                        extracted_dirs.append(d)
                
                if extracted_dirs:
                    files_found = True
                    return set_warning_status(
                        "Tech support was extracted but is missing logs/k8_infra directory",
                        "Tech support is missing logs/k8_infra directory"
                    )
                else:
                    print("Tech support extraction appears incomplete or failed")
    
    # Final results determination
    if not matches:
        # Check if we tried but couldn't find any SM log files to search
        if not files_found:
            print("[WARNING] No SM log files found to search for certificate check")
            
            # Additional diagnostic output
            find_cmd = "find {0} | grep -i sm".format(shell_quote(node_dir))
            find_result = run_command(find_cmd)
            if find_result:
                print("Available paths with 'sm' in the name:\n{0}".format(find_result))
                
            results["checks"]["certificate_check"]["status"] = "WARNING"
            results["checks"]["certificate_check"]["details"] = ["Unable to find SM log files for certificate bug check"]
            return False
            
        # If we found files but no matches, that's a PASS
        else:
            print("[PASS] No instances of CA certificate bug (CSCwm35992) found")
            results["checks"]["certificate_check"]["status"] = "PASS"
            results["checks"]["certificate_check"]["details"] = ["No certificate issues found in SM logs"]
            return True
    else:
        first_match = matches[0]
        print("[FAIL] Found {0} instances of CA certificate bug (CSCwm35992)".format(len(matches)))
        
        # Format the error message with proper indentation for the report
        # Using consistent 4-space indentation for all lines
        error_lines = first_match.strip().split('\n')
        indented_error = "\n    ".join(error_lines)  # 4 spaces for alignment with Details column
        
        # Store only the specific error message in details
        results["checks"]["certificate_check"]["status"] = "FAIL"  
        results["checks"]["certificate_check"]["details"] = [
            "Certificate name validation error detected: \n\n    {0}".format(indented_error)
        ]
        
        # Add the explanation and recommendation
        results["checks"]["certificate_check"]["explanation"] = "Certificate names with spaces are not supported."
        results["checks"]["certificate_check"]["recommendation"] = (
            "1. Remove this CA certificate and re-add it using a name that does not contain spaces.\n"
            "  2. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n"
            "  3. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation."
        )
        results["checks"]["certificate_check"]["reference"] = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwm35992"
        
        return True

def _search_nd21_logs(paths, marker):
    matches = []
    complete = bool(paths)
    needle = marker.encode("ascii")
    for path in paths:
        try:
            stream = gzip.GzipFile(filename=path, mode="rb") if path.endswith(".gz") else open(path, "rb")
            with stream:
                for line in stream:
                    if needle in line:
                        matches.append(line.decode("utf-8", "replace").strip())
        except (IOError, EOFError, zlib.error):
            complete = False
    return matches, complete


@robust_check("iso_check")
def check_ISOs_CSCwn94394(tech_file):
    """OPTIMIZED: Multiple ISOs bug check using file cache and unified commands"""
    print_section("Checking Multiple ISOs (CSCwn94394) - Optimized on {0}".format(NODE_NAME))
    update_status("running", "Optimized multiple ISOs check", 95)
    
    # Version check - not applicable on 4.1.x and later
    ctx = get_validation_context()
    if ctx.nd_version and ctx.is_version_applicable(4, 1):
        print("[PASS] ND version {0} >= 4.1 - Multiple ISOs check not applicable".format(ctx.nd_version))
        CheckResult.set_pass("iso_check", "Version 4.1.x or later, check not applicable")
        return True
    
    search_string = "invalid number of ISO"
    files_examined = False
    matches = []
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use file cache for faster file discovery
    cache = get_file_cache()
    boot_hook_files = cache.find_files("boot-hook*")
    
    if ctx.is_nd21():
        matches, files_examined = _search_nd21_logs(boot_hook_files, search_string)
        if not matches and not files_examined:
            return CheckResult.set_warning("iso_check",
                "Could not verify the multiple ISO check on ND 2.1 without readable boot-hook logs")
    elif boot_hook_files:
        files_examined = True
        print("Found {0} boot-hook log files in extracted tech support".format(len(boot_hook_files)))
        
        # Use a unified search command that works with both .gz and regular files
        # This is more efficient than searching each file individually
        search_cmd = "find {0} -type f -name 'boot-hook*' -print0 | xargs -0 zgrep '{1}' 2>/dev/null || true".format(shell_quote(node_dir), search_string)
        print("Searching all boot-hook files for ISO errors")
        output = run_command(search_cmd)
        
        if output and not output.startswith("Error:") and search_string in output:
            matches = output.strip().split('\n')
            print("Found {0} matches in boot-hook files".format(len(matches)))
    else:
        # If no boot-hook files were found in the extracted directories
        print("No boot-hook logs found in extracted tech support")
        
        # Check if tech support has the expected structure
        if os.path.exists("{0}/conf-diag".format(node_dir)):
            files_examined = True
            print("The conf-diag directory exists but contains no boot-hook logs")
        else:
            print("The conf-diag directory is missing from extracted tech support")
            
            # Verify if tech support was properly extracted by checking for other common directories
            common_dirs = ["systeminfo", "logs", "k8-diag", "storage-diag"]
            extracted_dirs = []
            for d in common_dirs:
                if os.path.exists("{0}/{1}".format(node_dir, d)):
                    extracted_dirs.append(d)
            
            if extracted_dirs:
                files_examined = True
                print("Tech support was extracted but is missing conf-diag directory")
            else:
                print("Tech support extraction appears incomplete or failed")
    
    # Final results determination
    if not matches:
        # Check if we tried but couldn't find any boot-hook files to search
        if not files_examined:
            print("[WARNING] No boot-hook log files found to search for ISO check")
            results["checks"]["iso_check"]["status"] = "WARNING"
            results["checks"]["iso_check"]["details"] = ["Unable to find boot-hook logs for multiple ISO check"]
            return False
            
        # If we found files but no matches, that's a PASS
        else:
            print("[PASS] No instances of multiple ISOs boot-hook bug (CSCwn94394) found")
            results["checks"]["iso_check"]["status"] = "PASS"
            results["checks"]["iso_check"]["details"] = ["No multiple ISO issues found"]
            return True
    else:
        # Report the results
        first_match = matches[0]
        print("[FAIL] Found {0} instances of multiple ISOs in boot-hook bug (CSCwn94394)".format(len(matches)))
        
        # Extract ISO list if possible
        iso_list = []
        
        # Look for ISO list with a similar unified approach for efficiency
        quoted_node_dir = shell_quote(node_dir)
        iso_search_cmd = "zgrep 'iso list' {0}/conf-diag/boot-hook* 2>/dev/null || zgrep 'iso list' {0}/boot-hook* 2>/dev/null || true".format(quoted_node_dir)
        if ctx.is_nd21():
            iso_output = "\n".join(_search_nd21_logs(boot_hook_files, "iso list")[0])
        else:
            iso_output = run_command(iso_search_cmd)
        
        if iso_output and "iso list" in iso_output:
            iso_lines = iso_output.strip().split('\n')
            for line in iso_lines:
                if "iso list" in line:
                    # Try regex extraction
                    match = re.search(r'"iso list":\[(.*?)\]', line)
                    if match:
                        iso_string = match.group(1)
                        iso_list = [item.strip(' "\'') for item in iso_string.split(',')]
                        break
        
        results["checks"]["iso_check"]["status"] = "FAIL"
        
        if iso_list:
            # Format with proper indentation - 4 spaces for alignment with Details column
            iso_list_formatted = "\n    ".join(["[{0}] {1}".format(i+1, iso) for i, iso in enumerate(iso_list)])
            match_lines = first_match.strip().split('\n')
            match_formatted = "\n    ".join(match_lines)
            
            # Include specific error details in the array
            combined_detail = "Multiple ISOs in boot-hook detected: \n\n    {0}\n\n    Multiple ISOs found:\n    {1}".format(match_formatted, iso_list_formatted)
            results["checks"]["iso_check"]["details"] = [combined_detail]
        else:
            # Format with proper indentation - 4 spaces for alignment
            match_lines = first_match.strip().split('\n')
            match_formatted = "\n    ".join(match_lines)
            
            # Include specific error details in the array
            results["checks"]["iso_check"]["details"] = [
                "Multiple ISOs in boot-hook detected: \n\n    {0}".format(match_formatted)
            ]
        
        # Add explanation and recommendation at the top level
        results["checks"]["iso_check"]["explanation"] = "Only one ISO can be in the firmware directory on the running ND version."
        results["checks"]["iso_check"]["recommendation"] = "Contact TAC for assistance in removing the unneeded ISO images."
        results["checks"]["iso_check"]["reference"] = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwn94394"
        
        return True

@robust_check("lvm_pvs_check")
def check_lvm_pvs(tech_file):
    """
    OPTIMIZED: Check for LVM PVs with empty elasticsearch volumes using file cache and streaming
    
    Check if both elasticsearch.nir and elasticsearch physical volumes exist with PSize = PFree,
    which means volumes exist but contain no data - a condition that can cause issues with 
    NDI enablement post-upgrade (CSCwe91228)
    """
    print_section("Checking LVM Elasticsearch Volumes (CSCwe91228) - Optimized on {0}".format(NODE_NAME))
    update_status("running", "Optimized LVM PVs check", 95)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use file cache instead of find command
    cache = get_file_cache()
    lvm_pvs_files = cache.find_files("lvm-pvs")
    
    if not lvm_pvs_files:
        print("[PASS] lvm-pvs file not found, skipping check")
        results["checks"]["lvm_pvs_check"] = {"status": "PASS", "details": ["No empty Elasticsearch PVs found"]}
        return True
        
    lvm_pvs_file = lvm_pvs_files[0]
    print("Found lvm-pvs file: {0}".format(lvm_pvs_file))
    
    # Read the file content
    try:
        with open(lvm_pvs_file, 'r') as f:
            content = f.read()
        
        # Look for the specific problematic entries with PSize = PFree = 2.18t
        elasticsearch_nir_line = None
        elasticsearch_line = None
        
        diagnostic_lines = []
        found_header = False
        
        for line in content.splitlines():
            if "PV             VG" in line:
                diagnostic_lines.append(line)
                found_header = True
                continue
                
            if found_header:
                if "/dev/sda1" in line and "elasticsearch.nir" in line:
                    elasticsearch_nir_line = line
                    diagnostic_lines.append(line)
                elif "/dev/sdb1" in line and "elasticsearch" in line and not "cisco.nir.main.elasticsearch" in line:
                    elasticsearch_line = line
                    diagnostic_lines.append(line)
        
        # Check if both PVs are found with the exact problematic condition: PSize = PFree = 2.18t
        has_elasticsearch_nir_empty = elasticsearch_nir_line and "2.18t    2.18t" in elasticsearch_nir_line
        has_elasticsearch_empty = elasticsearch_line and "2.18t    2.18t" in elasticsearch_line
        
        # Initialize results dictionary with proper structure
        results["checks"]["lvm_pvs_check"] = {
            "status": "PASS",
            "details": []
        }
        
        # Add diagnostic output first
        if diagnostic_lines:
            results["checks"]["lvm_pvs_check"]["details"].append("LVM Physical Volume Details:")
            for line in diagnostic_lines:
                results["checks"]["lvm_pvs_check"]["details"].append(line)
        
        # Set result based on findings - only WARNING if both PVs exist and have PSize = PFree = 2.18t
        if has_elasticsearch_nir_empty and has_elasticsearch_empty:
            print("[WARNING] Both elasticsearch.nir and elasticsearch physical volumes detected with empty space")
            results["checks"]["lvm_pvs_check"]["status"] = "WARNING"
            # Add explanation and recommendation at the top level
            results["checks"]["lvm_pvs_check"]["explanation"] = "Due to CSCwe91228, if NDI is deleted before upgrade, enablement of new NDI\n  post-upgrade can fail."
            results["checks"]["lvm_pvs_check"]["recommendation"] = "Contact TAC to apply the workaround if enablement of NDI fails post-upgrade."
            results["checks"]["lvm_pvs_check"]["reference"] = "https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe91228"
        else:
            print("[PASS] No problematic LVM volume configuration detected")
            results["checks"]["lvm_pvs_check"]["status"] = "PASS"
            if elasticsearch_nir_line or elasticsearch_line:
                results["checks"]["lvm_pvs_check"]["details"].append("\nElasticsearch volumes exist but don't show the problematic empty state condition.")
            else:
                results["checks"]["lvm_pvs_check"]["details"].append("\nNo elasticsearch volumes detected.")
            
            # Always use this simpler message for PASS status
            results["checks"]["lvm_pvs_check"]["details"] = ["No empty Elasticsearch PVs found"]
        
        return True
            
    except Exception as e:
        print("[WARNING] Error reading lvm-pvs file: {0}".format(str(e)))
        results["checks"]["lvm_pvs_check"] = {
            "status": "PASS",
            "details": ["No empty Elasticsearch PVs found"]
        }
        return False

@robust_check("dcnm_lic_check")
def check_dcnm_lic(tech_file):
    """Detect unready NDFC licensing pods on every ND version (CSCwx53713)."""
    print_section("Dcnm Lic Readiness Check (CSCwx53713) on {0}".format(NODE_NAME))
    update_status("running", "Checking dcnm-lic readiness", 95)
    nd21 = get_validation_context().is_nd21()
    pods = _read_k8_pods()
    result = {"status": "PASS", "details": []}
    results["checks"]["dcnm_lic_check"] = result
    if nd21 and not pods:
        result.update(status="WARNING", details=[
            "Could not verify dcnm-lic readiness on ND 2.1 from k8-pods or k8-diag/k8-pods-describe"])
    elif pods is None:
        result.update(status="WARNING", details=["k8-pods not found"])
    else:
        licensing_pods = [pod for pod in pods if pod["NAME"].startswith("dcnm-lic-")]
        incomplete = False
        for pod in licensing_pods:
            ready = re.match(r'^(\d+)/(\d+)$', pod["READY"])
            if nd21 and (not ready or not int(ready.group(2)) or not pod["NAMESPACE"] or not pod["STATUS"]):
                incomplete = True
                continue
            if ready and int(ready.group(1)) < int(ready.group(2)):
                result["details"].append("Pod {0}/{1} is {2} but not Ready ({3})".format(
                    pod["NAMESPACE"], pod["NAME"], pod["STATUS"], pod["READY"]))
        if result["details"]:
            result.update(
                status="FAIL",
                explanation="Due to CSCwx53713, an ND upgrade can fail and require a re-image and restore when the NDFC licensing pod (dcnm-lic) is Running but not Ready before the upgrade.",
                recommendation="Do not start the upgrade. Contact Cisco TAC to recover the dcnm-lic pod before upgrading.",
                reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwx53713")
        elif incomplete:
            result.update(status="WARNING", details=["Could not verify all dcnm-lic container readiness on ND 2.1"])
        elif licensing_pods:
            result["details"] = ["All dcnm-lic pods are Ready"]
        elif nd21:
            result["details"] = ["No dcnm-lic pods in the ND 2.1 pod inventory, check not applicable on ND 2.1"]
        else:
            result["details"] = ["No dcnm-lic pod found (NDFC not deployed), check not applicable"]
    print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
    return result["status"] != "FAIL"


@robust_check("thindatalv_check")
def check_thindatalv(tech_file):
    """Check the pre-4.0 ThinDataLV pool's Data% (CSCww74444)."""
    print_section("ThinDataLV Free Space Check (CSCww74444) on {0}".format(NODE_NAME))
    update_status("running", "Checking ThinDataLV free space", 95)
    ctx = get_validation_context()
    result = {"status": "PASS", "details": []}
    results["checks"]["thindatalv_check"] = result
    if ctx.nd_version_tuple and ctx.is_version_applicable(4, 0):
        result["details"] = ["ND 4.x does not use ThinDataLV, check not applicable"]
    else:
        files = _find_exact("lvm-lvs")
        if not files:
            result.update(status="WARNING" if ctx.nd_version_tuple else "PASS",
                          details=["lvm-lvs not found"])
        else:
            data_span = None
            data_percent = None
            found = False
            with open(files[0], 'r') as stream:
                for line in stream:
                    headers = list(re.finditer(r'\S+', line))
                    names = [token.group() for token in headers]
                    if "LV" in names and "Data%" in names:
                        index = names.index("Data%")
                        # Include the leading padding: numeric values are right aligned.
                        start = headers[index - 1].end() if index else 0
                        end = headers[index + 1].start() if index + 1 < len(headers) else len(line)
                        data_span = (start, end)
                        continue
                    fields = line.split()
                    if not fields or fields[0] != "ThinDataLV":
                        continue
                    found = True
                    if data_span is not None:
                        value = line[data_span[0]:data_span[1]].strip()
                        if re.match(r'^\d+(?:\.\d+)?$', value):
                            data_percent = float(value)
                    else:
                        # Standard lvs layout: LV VG Attr LSize, then optional Pool/Origin.
                        for token in fields[4:]:
                            if re.match(r'^\d+\.\d+$', token):
                                data_percent = float(token)
                                break
                    break
            if data_percent is None:
                result.update(status="WARNING", details=["Could not parse ThinDataLV Data%" if found else "ThinDataLV not found"])
            elif data_percent >= 67.0:
                result.update(
                    status="FAIL",
                    details=["ThinDataLV (vg_ifc0) is {0:.2f}% used, only {1:.2f}% free".format(data_percent, 100.0 - data_percent)],
                    explanation="Due to CSCww74444, the upgrade can stall at 'Disable Services' and fail when the ThinDataLV thin pool has too little free space (the upgrade requires at least 10% free; at least 33% free is recommended before upgrading).",
                    recommendation="Reboot the ND nodes one at a time to release temporary data held in the thin pool, wait for the cluster to be healthy, and rerun this script. If ThinDataLV is still 67% or more used, contact Cisco TAC before upgrading.",
                    reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCww74444")
            else:
                result["details"] = ["ThinDataLV is {0:.2f}% used ({1:.2f}% free)".format(data_percent, 100.0 - data_percent)]
    print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
    return result["status"] != "FAIL"


# ND 4.3.1 and later (CSCwv17039) grow the CockroachDB secure volume to 16 GiB on these
# deployment profiles; storaged extends it only inside the volume group that holds it.
CDB_SECURE_LV = "cdb.secure.datadir"
CDB_SECURE_TARGET_BYTES = 16 * 1024 ** 3
CDB_EXPANSION_PROFILES = ("physical-standard", "physical-large", "virtual-data")
_LVM_UNITS = {"B": 1, "KIB": 1024, "MIB": 1024 ** 2, "GIB": 1024 ** 3, "TIB": 1024 ** 4}


def _lvm_records(path, marker):
    """Yield {field: value} for each record of an lvdisplay/vgdisplay listing."""
    record = None
    with open(path, 'r') as stream:
        for line in stream:
            if marker in line:
                if record:
                    yield record
                record = {}
            elif record is not None:
                # vgdisplay prints "Free  PE / Size" with two spaces inside the field name.
                parts = re.split(r'\s{2,}', line.strip().replace("Free  PE", "Free PE"), maxsplit=1)
                if len(parts) == 2:
                    record[parts[0]] = parts[1]
    if record:
        yield record


def _lvm_bytes(value):
    match = re.match(r'^<?\s*([0-9.]+)\s*([KMGT]?i?B)\s*$', value or "", re.IGNORECASE)
    if not match:
        return None
    return float(match.group(1)) * _LVM_UNITS.get(match.group(2).upper(), 0) or None


def _deployment_profile(ctx):
    """Return the ND deployment (storage) profile name, or None when it cannot be resolved."""
    files = _find_exact("acs-checks/acs_system_config")
    if files:
        in_storage = False
        with open(files[0], 'r') as stream:
            for line in stream:
                key, _, value = line.split("#", 1)[0].strip().partition(":")
                if line[:1].strip():
                    in_storage = key == "storageProfile"
                elif in_storage and key == "profileName" and value.strip():
                    return value.strip().strip("'\"").lower()
    if not ctx.node_type or not ctx.model:
        return None
    files = _find_exact("boot-diag/config/k8cfg.yaml") or _find_exact("conf-diag/k8cfg.yaml")
    if not files:
        return None
    entries = []
    in_profiles = False
    with open(files[0], 'r') as stream:
        for line in stream:
            text = line.split("#", 1)[0].rstrip()
            if not text:
                continue
            if not in_profiles:
                in_profiles = text == "deployment-profiles:"
                continue
            if not text[:1].isspace() and not text.startswith("-"):
                break
            item = text.strip()
            if item.startswith("- "):
                entries.append({})
                item = item[2:]
            key, _, value = item.partition(":")
            if entries and key.strip() in ("platform", "model", "name"):
                entries[-1][key.strip()] = value.strip().strip("'\"")
    profiles = dict((entry["model"], entry["name"].lower()) for entry in entries
                    if entry.get("platform") == ctx.node_type and entry.get("model") and entry.get("name"))
    if ctx.model in profiles:
        return profiles[ctx.model]
    # ND resolves an exact model first, then the longest wildcard prefix.
    matches = [pattern for pattern in profiles if pattern.endswith("*") and ctx.model.startswith(pattern[:-1])]
    return profiles[max(matches, key=len)] if matches else None


def check_cdb_secure_volume(tech_file):
    """Verify cdb.secure.datadir can grow to 16 GiB in its own volume group (CSCwv17039)."""
    print_section("CDB Secure Volume Expansion Check (CSCwv17039) on {0}".format(NODE_NAME))
    update_status("running", "Checking CDB secure volume expansion space", 98)
    ctx = get_validation_context()
    if ctx.is_nd21():
        return _nd21_not_applicable("cdb_secure_volume_check", "The CDB secure volume expansion requires ND 4.x")
    result = {"status": "PASS", "details": []}
    results["checks"]["cdb_secure_volume_check"] = result
    gib = float(1024 ** 3)

    lv_files = _find_exact("coreos-diag/storage/lvdisplay")
    vg_files = _find_exact("coreos-diag/storage/vgdisplay")
    if not lv_files or not vg_files:
        if ctx.nd_version_tuple and ctx.is_version_applicable(4, 0):
            result.update(status="WARNING", details=["coreos-diag/storage lvdisplay/vgdisplay not found in techsupport"])
        else:
            result["details"] = ["No CDB secure volume on this ND release, check not applicable"]
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    vgs = dict((record.get("VG Name"), record) for record in _lvm_records(vg_files[0], "--- Volume group ---"))
    lvs = list(_lvm_records(lv_files[0], "--- Logical volume ---"))
    secure = [lv for lv in lvs if lv.get("LV Name") == CDB_SECURE_LV]
    if not secure:
        result["details"] = ["No {0} volume on this node, check not applicable".format(CDB_SECURE_LV)]
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    vg_name = secure[0].get("VG Name")
    vg = vgs.get(vg_name) or {}
    pe_bytes = _lvm_bytes(vg.get("PE Size"))
    free_match = re.match(r'^(\d+)\s*/', vg.get("Free PE / Size", ""))
    current_le = secure[0].get("Current LE", "")
    if not pe_bytes or not free_match or not current_le.isdigit():
        result.update(status="WARNING", details=["Could not read the size of {0} or free space in VG {1}".format(CDB_SECURE_LV, vg_name)])
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    current = int(current_le) * pe_bytes
    free = int(free_match.group(1)) * pe_bytes
    if current >= CDB_SECURE_TARGET_BYTES:
        result["details"] = ["{0} is already {1:.2f} GiB, no expansion needed".format(CDB_SECURE_LV, current / gib)]
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    needed = CDB_SECURE_TARGET_BYTES - current
    needed_extents = int((needed + pe_bytes - 1) // pe_bytes)
    summary = "{0} is {1:.2f} GiB in VG {2}; growing it to 16 GiB needs {3:.2f} GiB free and {2} has {4:.2f} GiB free".format(
        CDB_SECURE_LV, current / gib, vg_name, needed / gib, free / gib)
    if int(free_match.group(1)) >= needed_extents:
        result["details"] = [summary]
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    profile = _deployment_profile(ctx)
    if profile and profile not in CDB_EXPANSION_PROFILES:
        result["details"] = ["Deployment profile {0} does not expand {1}, check not applicable".format(profile, CDB_SECURE_LV)]
        print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
        return True

    others = sorted(((int(lv["Current LE"]) * pe_bytes, lv.get("LV Name")) for lv in lvs
                     if lv.get("VG Name") == vg_name and lv.get("LV Name") != CDB_SECURE_LV
                     and lv.get("Current LE", "").isdigit()), reverse=True)[:3]
    details = ["{0} ({1:.2f} GiB short)".format(summary, (needed - free) / gib)]
    if others:
        details.append("Largest volumes in {0}: {1}".format(
            vg_name, ", ".join("{0} {1:.2f} GiB".format(name, size / gib) for size, name in others)))
    explanation = ("Upgrading to ND 4.3.1 or later (CSCwv17039) grows the CockroachDB secure volume {0} from 4 GiB "
                   "to 16 GiB. It can only grow inside VG {1}. Without enough free space, CockroachDB cannot start on "
                   "this node and the upgrade stops in FailedToActivate (core infra services fail to activate).").format(
                       CDB_SECURE_LV, vg_name)
    if profile:
        result.update(status="FAIL", details=details, explanation=explanation,
                      recommendation="Do not start the upgrade. Contact Cisco TAC to free space in VG {0} before upgrading.".format(vg_name),
                      reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwv17039")
    else:
        details.append("Could not determine the deployment profile; the volume grows on {0}".format(", ".join(CDB_EXPANSION_PROFILES)))
        result.update(status="WARNING", details=details, explanation=explanation,
                      recommendation="Contact Cisco TAC to confirm the deployment profile and free space in VG {0} before upgrading.".format(vg_name),
                      reference="https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwv17039")
    print("[{0}] {1}".format(result["status"], "; ".join(result["details"])))
    return result["status"] != "FAIL"


def get_cluster_node_count():
    """
    Get the number of active nodes in the cluster from acs show nodes output.
    Returns the count of nodes with Master role and Active status.
    """
    try:
        ctx = get_validation_context()
        if ctx.is_nd21():
            nodes = _nd21_nodes(ctx)
            if not nodes:
                return None
            return sum(1 for node in nodes if node.get("Role") == "Master" and node.get("Status") == "Active")
        output = acs_show_nodes()
        
        if not output:
            print("[WARNING] Could not retrieve node information for node count")
            return None
        
        node_count = 0
        lines = output.strip().split('\n')
        
        for line in lines:
            # Skip header and border lines
            if "NAME (*=SELF)" in line or not line.strip():
                continue
            
            # Skip table border lines
            stripped = line.strip()
            if stripped:
                is_border = True
                for c in stripped:
                    char_code = ord(c)
                    if char_code not in [43, 45, 124, 166] and not (9474 <= char_code <= 9532):
                        is_border = False
                        break
                if is_border:
                    continue
            
            # Skip horizontal separators
            if '----------' in line:
                continue
            
            # Check if this is a node line
            delimiter = None
            for c in line:
                if ord(c) in [9474, 166]:  # │ or ¦
                    delimiter = c
                    break
            
            if delimiter:
                parts = [p.strip() for p in line.split(delimiter) if p.strip()]
                
                # Skip lines that are all dashes
                if parts and all(all(c == '-' for c in p) for p in parts):
                    continue
                
                # Need at least 7 parts for a valid node line
                if len(parts) >= 7:
                    role = parts[3].strip()
                    status = parts[6].strip()
                    
                    # Count nodes with Master role and Active status
                    if role.lower() == "master" and "active" in status.lower():
                        node_count += 1
        
        print("[INFO] Detected {0} active node(s) in cluster".format(node_count))
        return node_count
        
    except Exception as e:
        print("[WARNING] Error counting cluster nodes: {0}".format(str(e)))
        return None


def _is_valid_ip_address(ip_str):
    """Return True if ip_str is a valid IPv4 or IPv6 address (supports Python 2 and 3)."""
    if not ip_str:
        return False
    # Prefer ipaddress module (Python 3.3+ / backport) for rigorous validation
    try:
        import ipaddress
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False
    except ImportError:
        pass
    # Python 2 fallback — heuristic validation
    # Strip CIDR suffix if present (defensive; callers should strip before calling)
    addr = ip_str.split("/")[0] if "/" in ip_str else ip_str
    # IPv4: four dot-separated decimal octets, no colons
    if "." in addr and ":" not in addr:
        parts = addr.split(".")
        if len(parts) == 4:
            try:
                return all(0 <= int(p) <= 255 for p in parts)
            except ValueError:
                return False
    # IPv6: must contain at least two colons (e.g. 2605:7b40:6e:101::14)
    if ":" in addr:
        return addr.count(":") >= 2
    return False


def _check_persistent_ip_from_acs_system_config(cache, ctx, node_count, required_ip_count):
    """
    Parse acs_system_config to extract externalIpConfigs for ND >= 4.1.

    The acs_system_config file contains an externalIpConfigs section like:
        externalIpConfigs:
        - targetNetwork: Data
          externalIPs:
          - 172.16.1.11
          - 172.16.1.12

    This function counts the externalIPs under targetNetwork: Data and validates
    that the count meets the required minimum for the cluster size.
    """
    print("[INFO] ND version >= 4.1 - checking persistent IPs from acs_system_config")

    config_files = cache.find_files("acs-checks/acs_system_config")
    if not config_files:
        print("[WARNING] acs_system_config file not found in tech support")
        return CheckResult.set_warning(
            "persistent_ip_check",
            "Could not locate acs_system_config file in tech support for persistent IP check",
            explanation="Unable to determine persistent IP configuration - acs_system_config file not found.",
            recommendation="Verify that at least {0} persistent IP addresses are properly configured before proceeding with upgrade.".format(required_ip_count),
            reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                     "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
        )

    config_file = config_files[0]
    print("Found acs_system_config: {0}".format(config_file))

    try:
        with open(config_file, 'r') as f:
            lines = f.readlines()

        # Parse externalIpConfigs section for Data network IPs
        data_external_ips = []
        in_external_ip_configs = False
        in_data_block = False
        in_external_ips_list = False

        for line in lines:
            stripped = line.strip()

            # Detect the start of externalIpConfigs section
            if stripped == "externalIpConfigs:":
                in_external_ip_configs = True
                continue

            if not in_external_ip_configs:
                continue

            # Detect end of externalIpConfigs section (top-level key at indent 0)
            if line[0:1] not in (' ', '-', '') and ':' in stripped and not stripped.startswith('-'):
                break

            # Detect a new block item (- targetNetwork: ...)
            if stripped.startswith("- targetNetwork:"):
                target = stripped.split(":", 1)[1].strip()
                in_data_block = (target == "Data")
                in_external_ips_list = False
                continue

            if not in_data_block:
                continue

            # Detect externalIPs list start
            if stripped == "externalIPs:":
                in_external_ips_list = True
                continue

            # Collect IP addresses from the list
            if in_external_ips_list:
                if stripped.startswith("- "):
                    ip_address = stripped[2:].strip()
                    # Accept both IPv4 and IPv6 addresses
                    if _is_valid_ip_address(ip_address):
                        data_external_ips.append(ip_address)
                        print("  Found data-external-services IP: {0}".format(ip_address))
                    else:
                        print("  Skipping invalid IP entry: {0}".format(ip_address))
                else:
                    # End of externalIPs list
                    in_external_ips_list = False

        ip_count = len(data_external_ips)

        if ip_count == 0:
            print("[FAIL] Found 0 persistent IP addresses in acs_system_config externalIpConfigs (Data)")
            return CheckResult.set_fail(
                "persistent_ip_check",
                "Found 0 persistent IP addresses in acs_system_config Data network configuration (required: {0})".format(required_ip_count),
                explanation="The acs_system_config externalIpConfigs has ZERO Persistent IP addresses for Data network.\n  "
                           "This will likely result in upgrade failure as persistent IPs are required for data services.\n  "
                           "Required: {0} persistent IPs for a {1}-node cluster.".format(required_ip_count, node_count if node_count else "unknown"),
                recommendation="1. Configure at least {0} persistent IP addresses for the Data network before attempting upgrade.\n  "
                              "2. Consult the Nexus Dashboard deployment guide for proper persistent IP configuration.\n  "
                              "3. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                              "4. If the check is still a FAIL, contact Cisco TAC for assistance.".format(required_ip_count),
                reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                         "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
            )
        elif ip_count < required_ip_count:
            print("[FAIL] Found {0} persistent IP addresses in acs_system_config (less than required {1})".format(ip_count, required_ip_count))
            return CheckResult.set_fail(
                "persistent_ip_check",
                ["Found {0} persistent IP addresses in acs_system_config Data network (required: {1} for {2}-node cluster)".format(
                    ip_count, required_ip_count, node_count if node_count else "unknown"),
                 "Data network IPs: {0}".format(", ".join(data_external_ips))],
                explanation="The acs_system_config is configured with {0} Persistent IP addresses for Data network,\n  "
                           "which is less than the required minimum of {1} for a {2}-node cluster.\n  "
                           "This will likely result in upgrade failure.".format(ip_count, required_ip_count, node_count if node_count else "unknown"),
                recommendation="1. Configure at least {0} persistent IP addresses for the Data network before attempting upgrade.\n  "
                              "2. Consult the Nexus Dashboard deployment guide for proper persistent IP configuration.\n  "
                              "3. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                              "4. If the check is still a FAIL, contact Cisco TAC for assistance.".format(required_ip_count),
                reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                         "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
            )
        else:
            print("[PASS] Found {0} persistent IP addresses (meets minimum requirement of {1} for {2}-node cluster)".format(
                ip_count, required_ip_count, node_count if node_count else "unknown"))
            return CheckResult.set_pass(
                "persistent_ip_check",
                "Found {0} persistent IP addresses in acs_system_config (required: {1} for {2}-node cluster)".format(
                    ip_count, required_ip_count, node_count if node_count else "unknown")
            )

    except Exception as e:
        print("[ERROR] Failed to parse acs_system_config for persistent IPs: {0}".format(str(e)))
        return CheckResult.set_fail(
            "persistent_ip_check",
            ["Failed to parse acs_system_config for persistent IP config: {0}".format(str(e))],
            explanation="Could not determine persistent IP configuration due to parsing error",
            recommendation="1. Verify that at least {0} persistent IP addresses are configured before attempting upgrade.\n  "
                          "2. Contact Cisco TAC for assistance if required.".format(required_ip_count)
        )


@robust_check("persistent_ip_check")
def check_persistent_ip_config(tech_file):
    """
    OPTIMIZED: Check Nexus Dashboard Persistent IP configuration from external IP config files
    
    Validates external IP configurations from:
    - falcon-diag/externalipconfigs.yaml (ND < 4.1)
    - k8-diag/kubectl/k8-externalipconfigs.yaml (ND >= 4.1)
    
    Required persistent IPs:
    - Single node cluster (1 node): 3 persistent IPs
    - Multi-node cluster (3+ nodes): 5 persistent IPs
    
    This check only applies to ND version >= 3.2
    This is critical for upgrade success in some deployment scenarios.
    """
    print_section("Checking Persistent IP Configuration on {0}".format(NODE_NAME))
    update_status("running", "Checking persistent IP configuration", 97)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("persistent_ip_check", "This persistent IP requirement applies from ND 3.2")
    
    # Check ND version - this check only applies to ND 3.2 and later
    if not ctx.nd_version:
        print("[WARNING] Could not determine ND version")
        # Continue with check to be safe
    elif not ctx.is_version_applicable(3, 2):
        print("[PASS] ND version {0} < 3.2 - Persistent IP check not applicable".format(ctx.nd_version))
        return CheckResult.set_pass("persistent_ip_check", "Version below 3.2, check not applicable")
    else:
        print("ND version {0} >= 3.2 - proceeding with Persistent IP check".format(ctx.nd_version))
    
    # Determine cluster size and required persistent IP count
    node_count = get_cluster_node_count()
    
    # Set required IP count based on cluster size
    if node_count == 1:
        required_ip_count = 3
        print("[INFO] Single-node cluster detected - requiring {0} persistent IPs".format(required_ip_count))
    elif node_count is not None and node_count >= 3:
        required_ip_count = 5
        print("[INFO] Multi-node cluster ({0} nodes) detected - requiring {1} persistent IPs".format(node_count, required_ip_count))
    else:
        # Default to 5 IPs if we can't determine node count or have 2 nodes (unusual case)
        required_ip_count = 5
        if node_count is None:
            print("[WARNING] Could not determine cluster size - defaulting to {0} persistent IP requirement".format(required_ip_count))
        else:
            print("[INFO] {0}-node cluster detected - requiring {1} persistent IPs".format(node_count, required_ip_count))
    
    # For ND >= 4.1, check persistent IPs from acs_system_config instead of externalipconfigs.yaml.
    # When version detection fails (acs_version file missing from tech support), also fall back
    # to acs_system_config if the file exists and contains an externalIpConfigs section —
    # on ND 4.1+, k8-externalipconfigs.yaml data-external-services has empty IPs while the
    # actual persistent IP config lives in acs_system_config.
    _use_acs_config = ctx.is_version_applicable(4, 1)
    if not _use_acs_config:
        _acs_probe = cache.find_files("acs-checks/acs_system_config")
        if _acs_probe:
            try:
                with open(_acs_probe[0], 'r') as _f:
                    if "externalIpConfigs:" in _f.read():
                        print("[INFO] Found externalIpConfigs in acs_system_config — using acs_system_config path")
                        _use_acs_config = True
            except Exception:
                pass
    if _use_acs_config:
        return _check_persistent_ip_from_acs_system_config(cache, ctx, node_count, required_ip_count)
    
    # Try both possible external IP config file paths
    config_files = []
    
    # First try k8-diag path (ND >= 4.1)
    k8_pattern = "k8-diag/kubectl/k8-externalipconfigs.yaml"
    k8_files = cache.find_files(k8_pattern)
    if k8_files:
        config_files.extend(k8_files)
        print("Found k8-diag external IP config (ND >= 4.1): {0}".format(os.path.basename(k8_files[0])))
    
    # Then try falcon-diag path (ND < 4.1)
    falcon_pattern = "falcon-diag/externalipconfigs.yaml"
    falcon_files = cache.find_files(falcon_pattern)
    if falcon_files:
        config_files.extend(falcon_files)
        print("Found falcon-diag external IP config (ND < 4.1): {0}".format(os.path.basename(falcon_files[0])))
    
    # Also try wildcard patterns in case files are in subdirectories
    if not config_files:
        wildcard_patterns = [
            "*/k8-diag/kubectl/k8-externalipconfigs.yaml",
            "*/falcon-diag/externalipconfigs.yaml",
            "**/externalipconfigs.yaml"
        ]
        for pattern in wildcard_patterns:
            found_files = cache.find_files(pattern)
            if found_files:
                config_files.extend(found_files)
                print("Found external IP config via pattern {0}: {1}".format(pattern, os.path.basename(found_files[0])))
                break
    
    if not config_files:
        print("[WARNING] External IP config file not found in tech support")
        return CheckResult.set_warning(
            "persistent_ip_check",
            ["Could not locate externalipconfigs.yaml file in tech support",
             "Checked paths: falcon-diag/externalipconfigs.yaml, k8-diag/kubectl/k8-externalipconfigs.yaml"],
            explanation="Unable to determine persistent IP configuration - external IP config file not found.\n  "
                       "This could indicate no persistent IPs are configured, or the tech support is incomplete.",
            recommendation="Verify that at least {0} persistent IP addresses are properly configured before proceeding with upgrade.".format(required_ip_count),
            reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                     "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
        )
    
    # Use the first found config file
    config_file = config_files[0]
    config_type = "k8-diag" if "k8-diag" in config_file else "falcon-diag"
    print("Parsing {0} external IP config: {1}".format(config_type, os.path.basename(config_file)))
    
    try:
        # Parse the YAML file to extract external IP configurations
        data_external_ips = 0  # Only count data-external-services IPs
        all_external_ips = []
        external_ip_configs = []
        file_has_items_section = False
        
        # First, check if file contains expected content
        file_content = ""
        with open(config_file, 'r') as f:
            file_content = f.read()
        
        # Check for unexpected output (like error messages)
        if "items" not in file_content:
            print("[WARNING] External IP config file does not contain expected 'items' section")
            print("File content preview: {0}".format(file_content[:200]))
            return CheckResult.set_warning(
                "persistent_ip_check",
                "Persistent IP config could not be validated.",
                explanation="The Persistent IP configuration file exists but does not contain the expected YAML structure.",
                recommendation="Verify that at least {0} persistent IP addresses are properly configured before proceeding with upgrade.\n  "
                              "Check the Nexus Dashboard configuration for external IP settings.".format(required_ip_count),
                reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                         "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
            )
        
        # Stream processing to handle large config files efficiently
        with open(config_file, 'r') as f:
            in_external_ip_section = False
            current_config = {}
            in_data_external_services = False
            
            for line_num, line in enumerate(f, 1):
                line_stripped = line.strip()
                
                # Skip empty lines and comments
                if not line_stripped or line_stripped.startswith('#'):
                    continue
                
                # Calculate indentation level
                indent = len(line) - len(line.lstrip())
                
                # Check for start of items section
                if line_stripped == "items:" or (line_stripped.startswith("items:") and line_stripped.endswith("[]")):
                    file_has_items_section = True
                    if line_stripped.endswith("[]"):
                        # Empty items array - no external IPs configured
                        print("Found empty items array - no external IP configurations")
                        break
                    continue
                
                # Look for ExternalIpConfig items
                if line_stripped.startswith("- apiVersion:") and "case.cncf.io" in line_stripped:
                    current_config = {"name": "unknown", "externalIPs": []}
                    in_data_external_services = False
                    continue
                
                # Extract configuration name and check if it's data-external-services
                if "name:" in line_stripped and indent > 0:
                    name_match = line_stripped.split("name:")
                    if len(name_match) > 1:
                        config_name = name_match[1].strip()
                        current_config["name"] = config_name
                        in_data_external_services = (config_name == "data-external-services")
                        print("Found config: {0} (data-external-services: {1})".format(config_name, in_data_external_services))
                        continue
                
                # Look for externalIP section
                if line_stripped == "externalIP:" and indent > 0:
                    in_external_ip_section = True
                    continue
                
                # Process external IP addresses
                if in_external_ip_section:
                    if line_stripped.startswith("- ") and ("." in line_stripped or ":" in line_stripped):
                        # Extract IP address (supports both IPv4 and IPv6)
                        ip_address = line_stripped[2:].strip()
                        if _is_valid_ip_address(ip_address):
                            current_config["externalIPs"].append(ip_address)
                            all_external_ips.append(ip_address)
                            # Only count IPs from data-external-services for the requirement check
                            if in_data_external_services:
                                data_external_ips += 1
                                print("  Found data-external-services IP: {0}".format(ip_address))
                            else:
                                print("  Found {0} IP: {1}".format(current_config["name"], ip_address))
                    elif line_stripped and not line_stripped.startswith("-") and indent <= 4:
                        # End of externalIP section
                        in_external_ip_section = False
                        if current_config["externalIPs"]:
                            external_ip_configs.append(current_config.copy())
        
        # Add any remaining config if it has IPs
        if current_config.get("externalIPs"):
            external_ip_configs.append(current_config)
        
        # Analyze results - Only count data-external-services IPs for requirements
        if data_external_ips == 0:
            print("[FAIL] Found 0 persistent IP addresses in data-external-services")
            return CheckResult.set_fail(
                "persistent_ip_check",
                "Found 0 persistent IP addresses in data-external-services configuration (required: {0})".format(required_ip_count),
                explanation="The Nexus Dashboard data-external-services configuration has ZERO Persistent IP addresses.\n  "
                           "This will likely result in upgrade failure as persistent IPs are required for data services.\n  "
                           "Required: {0} persistent IPs for a {1}-node cluster.".format(required_ip_count, node_count if node_count else "unknown"),
                recommendation="1. Configure at least {0} persistent IP addresses for data-external-services before attempting upgrade.\n  "
                              "2. Consult the Nexus Dashboard deployment guide for proper persistent IP configuration.\n  "
                              "3. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                              "4. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation.".format(required_ip_count),
                reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                         "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
            )
        elif data_external_ips < required_ip_count:
            print("[FAIL] Found {0} persistent IP addresses in data-external-services (less than the required minimum of {1})".format(data_external_ips, required_ip_count))
            
            # Build details with IP list
            details = [
                "Found {0} persistent IP addresses in data-external-services (required: {1} for {2}-node cluster)".format(
                    data_external_ips, required_ip_count, node_count if node_count else "unknown")
            ]
            
            # Add details about data-external-services configuration
            for config in external_ip_configs:
                if config["name"] == "data-external-services" and config["externalIPs"]:
                    details.append(
                        "data-external-services IPs: {0}".format(", ".join(config["externalIPs"]))
                    )
            
            return CheckResult.set_fail(
                "persistent_ip_check",
                details,
                explanation="The Nexus Dashboard data-external-services is configured with {0} Persistent IP addresses,\n  "
                           "which is less than the required minimum of {1} for a {2}-node cluster.\n  "
                           "This will likely result in upgrade failure.".format(data_external_ips, required_ip_count, node_count if node_count else "unknown"),
                recommendation="1. Configure at least {0} persistent IP addresses for data-external-services before attempting upgrade.\n  "
                              "2. Consult the Nexus Dashboard deployment guide for proper persistent IP configuration.\n  "
                              "3. Re-run the Pre-upgrade script to confirm the check is now a PASS.\n  "
                              "4. If the check is still a FAIL, contact Cisco TAC for assistance in verification/remediation.".format(required_ip_count),
                reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/"
                         "cisco-nexus-dashboard-deployment-guide-41x/nd-prerequisites-41x.html#concept_zkj_3hj_cgc"
            )
        else:
            print("[PASS] Found {0} persistent IP addresses (meets minimum requirement of {1} for {2}-node cluster)".format(
                data_external_ips, required_ip_count, node_count if node_count else "unknown"))
            return CheckResult.set_pass(
                "persistent_ip_check",
                "Found {0} persistent IP addresses (required: {1} for {2}-node cluster)".format(
                    data_external_ips, required_ip_count, node_count if node_count else "unknown")
            )
        
    except Exception as e:
        print("[ERROR] Failed to parse external IP config file: {0}".format(str(e)))
        return CheckResult.set_fail(
            "persistent_ip_check",
            ["Failed to parse external IP config file: {0}".format(str(e)),
             "File: {0}".format(os.path.basename(config_file))],
            explanation="Could not determine persistent IP configuration due to parsing error",
            recommendation="1. Configure at least {0} persistent IP addresses for data-external-services before attempting upgrade.\n  "
                          "2. Consult the Nexus Dashboard deployment guide for proper persistent IP configuration.\n  "
                          "3. Contact Cisco TAC for assistance in verification/remediation if required.".format(required_ip_count)
        )
    
    return True

@robust_check("atom0_nvme_check")
def check_atom0_nvme(tech_file):
    """
    Check NVME drive health on physical Nexus Dashboard nodes.
    
    For physical ND nodes, validates that atom0_nvme is present in PVS file.
    This is critical to ensure NVME drive operability before upgrade.
    Virtual nodes skip this check as they don't have physical NVME drives.
    """
    print_section("Checking NVME Drive Health on {0}".format(NODE_NAME))
    update_status("running", "Checking NVME drive health", 97)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    
    # Check nodeType - if not available, show warning
    if not ctx.node_type:
        return CheckResult.set_warning(
            "atom0_nvme_check",
            "Unable to determine if nodeType is Physical or Virtual to proceed with check.",
            explanation="nodeType is required to determine whether atom0_nvme should be present in PVS file or not.",
            recommendation="If the ND is Virtual, you can safely ignore this check.\n"
                          "If the ND is Physical, verify the NVME drive health of all ND nodes via CIMC, or contact Cisco TAC for assistance."
        )
    
    # If Virtual, skip the check (PASS)
    if ctx.node_type == "Virtual":
        print("[PASS] Virtual ND node - NVME check not applicable")
        if ctx.is_nd21():
            return _nd21_not_applicable("atom0_nvme_check", "Virtual nodes do not have physical NVMe drives")
        return CheckResult.set_pass("atom0_nvme_check", "Virtual ND (check not applicable)")
    
    # Check model - G5 models (ND-NODE-G5S, ND-NODE-G5ST, ND-NODE-G5L, ND-NODE-G5LT) do not have NVME drives
    G5_MODELS = {"ND-NODE-G5S", "ND-NODE-G5ST", "ND-NODE-G5L", "ND-NODE-G5LT"}
    if ctx.model and ctx.model.upper() in {m.upper() for m in G5_MODELS}:
        print("[PASS] Model {0} does not contain NVME drives - check not applicable".format(ctx.model))
        return CheckResult.set_pass(
            "atom0_nvme_check",
            "{0} model does not have NVME drives (check not applicable)".format(ctx.model)
        )
    
    # Physical node - determine version and check appropriate PVS file
    print("Physical ND node detected - checking for NVME drive presence")
    
    # Use version from context
    nd_version = ctx.nd_version
    if not nd_version:
        print("[WARNING] acs_version file not found")
        return CheckResult.set_warning(
            "atom0_nvme_check",
            "PVS file not found in the tech support to confirm atom0_nvme presence",
            explanation="NVME drive operability needs to be confirmed to ensure successful upgrade.",
            recommendation="Verify NVME drive health in CIMC or contact Cisco TAC for assistance if required."
        )
    
    # Step 4: Determine which PVS file to check based on version
    pvs_file_to_check = None
    
    # Parse version to determine if >= 4.1.1g
    is_new_version = False
    if nd_version:
        try:
            # Extract major.minor version (e.g., "4.1.1g" -> "4.1")
            version_parts = nd_version.split('.')
            if len(version_parts) >= 2:
                major = int(version_parts[0])
                minor = int(version_parts[1])
                
                # Check if version >= 4.1
                if major > 4 or (major == 4 and minor >= 1):
                    is_new_version = True
                    print("Version >= 4.1.1g - checking coreos-diag/storage/pvdisplay")
                else:
                    print("Version < 4.1.1g - checking storage-diag/pvs")
        except Exception as e:
            print("[WARNING] Could not parse version: {0}".format(str(e)))
    
    # Check for pvdisplay first (if both exist, prefer this one per requirement 6c)
    pvdisplay_files = cache.find_files("coreos-diag/storage/pvdisplay")
    pvs_files = cache.find_files("storage-diag/pvs")
    # For ND 3.0.x and earlier, check for lvm-pvs at root level
    lvm_pvs_files = cache.find_files("lvm-pvs")
    
    if pvdisplay_files:
        pvs_file_to_check = pvdisplay_files[0]
        print("Using pvdisplay file: {0}".format(os.path.basename(pvs_file_to_check)))
    elif pvs_files:
        pvs_file_to_check = pvs_files[0]
        print("Using pvs file: {0}".format(os.path.basename(pvs_file_to_check)))
    elif lvm_pvs_files:
        pvs_file_to_check = lvm_pvs_files[0]
        print("Using lvm-pvs file (ND 3.0.x format): {0}".format(os.path.basename(pvs_file_to_check)))
    else:
        print("[WARNING] No PVS file found in tech support (checked: pvdisplay, pvs, lvm-pvs)")
        return CheckResult.set_warning(
            "atom0_nvme_check",
            "PVS file not found in the tech support to confirm atom0_nvme presence",
            explanation="NVME drive operability needs to be confirmed to ensure successful upgrade.",
            recommendation="Verify NVME drive health in CIMC or contact Cisco TAC for assistance if required."
        )
    
    # Step 5: Search for atom0_nvme in the PVS file
    print("Searching for atom0_nvme in PVS file...")
    atom0_nvme_found = False
    
    try:
        with open(pvs_file_to_check, 'r') as f:
            for line in f:
                if 'atom0_nvme' in line:
                    atom0_nvme_found = True
                    print("[PASS] Found atom0_nvme in PVS file: {0}".format(line.strip()))
                    break
    except Exception as e:
        print("[WARNING] Error reading PVS file: {0}".format(str(e)))
        return CheckResult.set_warning(
            "atom0_nvme_check",
            "PVS file not found in the tech support to confirm atom0_nvme presence",
            explanation="NVME drive operability needs to be confirmed to ensure successful upgrade.",
            recommendation="Verify NVME drive health in CIMC or contact Cisco TAC for assistance if required."
        )
    
    # Report results
    if atom0_nvme_found:
        print("[PASS] NVME drive confirmed operational")
        return CheckResult.set_pass("atom0_nvme_check", "NVME drive seen by ND in PVS file")
    else:
        print("[FAIL] atom0_nvme NOT found in PVS file")
        return CheckResult.set_fail(
            "atom0_nvme_check",
            "atom0_nvme doesn't exist in PVS file",
            explanation="NVME drive on the node may be inoperable which will result in upgrade failure.",
            recommendation="Contact TAC for further investigation and potential disk or appliance replacement prior to upgrade."
        )

@robust_check("atom0_vg_check")
def check_atom0_vg(tech_file):
    """
    OPTIMIZED: Check atom0 virtual group free space
    
    Validates that the atom0 VG has at least 50G free space for upgrade.
    This is critical to prevent upgrade failures at 'Deploy Kubernetes Stack' stage.
    This check applies only to ND 3.0.x (CSCwr43515).
    """
    print_section("Checking atom0 Virtual Group Space on {0}".format(NODE_NAME))
    update_status("running", "Checking atom0 VG space", 98)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("atom0_vg_check", "CSCwr43515 applies to ND 3.0.x")
    
    # CSCwr43515 applies only to ND 3.0.x. Use the parsed numeric tuple so
    # suffixes such as 3.0.2h remain applicable without string-prefix errors.
    if not ctx.nd_version or not ctx.nd_version_tuple:
        print("[WARNING] Unable to determine ND version for atom0 VG check")
        return CheckResult.set_warning(
            "atom0_vg_check",
            "Unable to determine ND version for atom0 VG check"
        )

    if ctx.nd_version_tuple[:2] != (3, 0):
        print("[PASS] ND version {0} is not 3.0.x - atom0 VG check not applicable".format(ctx.nd_version))
        return CheckResult.set_pass(
            "atom0_vg_check",
            "ND version {0} is not 3.0.x (check not applicable)".format(ctx.nd_version)
        )

    print("ND version {0} is 3.0.x - proceeding with atom0 VG check".format(ctx.nd_version))
    
    # Look for lvm-vgs files in storage-diag or similar directories
    vgs_patterns = [
        "lvm-vgs",
        "storage-diag/vgs",
        "*/lvm-vgs",
        "*/storage-diag/vgs"
    ]
    
    vgs_files = []
    for pattern in vgs_patterns:
        found_files = cache.find_files(pattern)
        if found_files:
            vgs_files.extend(found_files)
            print("Found VGS file via pattern {0}: {1}".format(pattern, os.path.basename(found_files[0])))
            break
    
    if not vgs_files:
        print("[WARNING] LVM VGS file not found in tech support")
        return CheckResult.set_warning("atom0_vg_check", "Unable to verify if atom0 vg has >50G free space")
    
    # Use the first found VGS file
    vgs_file = vgs_files[0]
    print("Parsing VGS file: {0}".format(os.path.basename(vgs_file)))
    
    try:
        atom0_free_space = None
        atom0_found = False
        
        with open(vgs_file, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line_stripped = line.strip()
                
                # Skip header lines and empty lines
                if not line_stripped or line_stripped.startswith("VG") or line_stripped.startswith("#"):
                    continue
                
                # Look for atom0 line (exact match to avoid atom0_nvme, atom0_ssd)
                parts = line_stripped.split()
                if len(parts) >= 7 and parts[0] == "atom0":
                    atom0_found = True
                    vfree_str = parts[6]  # VFree column (VG, #PV, #LV, #SN, Attr, VSize, VFree)
                    
                    print("Found atom0 VG: {0}".format(line_stripped))
                    print("VFree field: {0}".format(vfree_str))
                    
                    # Parse the free space value (could be like "91.21g", "<91.21g", "34.16g")
                    # Remove < symbols and extract numeric value
                    vfree_clean = vfree_str.replace('<', '').replace('>', '')
                    
                    # Extract numeric part and unit
                    import re
                    match = re.match(r'([0-9.]+)([gmtGMT])', vfree_clean)
                    if match:
                        value = float(match.group(1))
                        unit = match.group(2).lower()
                        
                        # Convert to GB
                        if unit == 'g':
                            atom0_free_space = value
                        elif unit == 't':
                            atom0_free_space = value * 1024  # TB to GB
                        elif unit == 'm':
                            atom0_free_space = value / 1024  # MB to GB
                        else:
                            atom0_free_space = value  # assume GB
                        
                        print("Parsed atom0 free space: {0:.2f} GB".format(atom0_free_space))
                        break
                    else:
                        print("[WARNING] Could not parse VFree value: {0}".format(vfree_str))
        
        # Analyze results
        if not atom0_found:
            print("[WARNING] atom0 VG not found in VGS output")
            return CheckResult.set_warning("atom0_vg_check", "Unable to verify if atom0 vg has >50G free space")
        elif atom0_free_space is None:
            print("[WARNING] Could not parse atom0 free space")
            return CheckResult.set_warning("atom0_vg_check", "Unable to verify if atom0 vg has >50G free space")
        elif atom0_free_space < 50.0:
            print("[FAIL] atom0 VG has {0:.2f}G free space (less than 50G required)".format(atom0_free_space))
            return CheckResult.set_fail(
                "atom0_vg_check",
                "atom0 vg has less than 50G free space",
                explanation="The atom0 virtual group requires 50G free space when performing an upgrade.\n  "
                           "Otherwise, upgrade may fail at 'Deploy Kubernetes Stack' stage.",
                recommendation="Contact Cisco TAC to help resize the atom0 virtual group before upgrade.",
                reference="https://bst.cisco.com/quickview/bug/CSCwr43515"
            )
        else:
            print("[PASS] atom0 VG has {0:.2f}G free space (meets 50G requirement)".format(atom0_free_space))
            return CheckResult.set_pass("atom0_vg_check", "atom0 vg has more than 50G free space")
        
    except Exception as e:
        print("[ERROR] Failed to parse VGS file: {0}".format(str(e)))
        return CheckResult.set_warning("atom0_vg_check", "Unable to verify if atom0 vg has >50G free space")
    
    return True

@robust_check("vnd_app_large_check")
def check_vnd_app_large(tech_file):
    """
    Check for vND SAN App-Large profile (CSCws77374)
    
    This check verifies if a Virtual ND is running with App-Large profile configuration.
    vND SAN App is only supported for Regular App Node (16 vCPUs/64GB RAM/500GB Disk)
    and Data Node (32 vCPUs/128GB RAM/3TB Disk).
    
    The check:
    1. Verifies ND version is 3.2.x
    2. Checks if model is SE-VIRTUAL-APP
    3. Checks if /dev/sdb1 atom0 has PSize ~1.5T in lvm-pvs
    4. Checks deploymentMode for "ndfc" presence
    
    Results:
    - FAIL: SE-VIRTUAL-APP + deploymentMode contains "ndfc" + disk size 1.5T
    - WARNING: SE-VIRTUAL-APP + deploymentMode does NOT contain "ndfc" + disk size 1.5T
    - PASS: All other scenarios
    
    Reference: CSCws77374 and ND Deployment Guide 4.1.x
    """
    print_section("Checking vND SAN App-Large Profile on {0}".format(NODE_NAME))
    update_status("running", "Checking vND SAN App-Large Profile", 99.5)
    
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    cache = get_file_cache()
    
    # Use shared context and cache
    ctx = get_validation_context()
    cache = ctx.cache
    if ctx.is_nd21():
        return _nd21_not_applicable("vnd_app_large_check", "CSCws77374 applies to the ND 3.2.x App-Large profile")
    
    # Step 1: Check ND version - only applicable for 3.2.x
    if not ctx.nd_version:
        return CheckResult.set_warning("vnd_app_large_check", "Unable to determine ND version")
    
    # Check if version is 3.2.x
    if not ctx.nd_version.startswith("3.2"):
        print("[PASS] Version is not 3.2.x (current: {0})".format(ctx.nd_version))
        return CheckResult.set_pass("vnd_app_large_check", "Version is not 3.2.x")
    
    print("Version is 3.2.x - proceeding with check")
    
    # Step 2: Check model from shared context
    if not ctx.model:
        print("[WARNING] model field not found in acs_system_config")
        return CheckResult.set_warning("vnd_app_large_check", "Unable to determine device type")
    
    model = ctx.model
    print("Using model from context: {0}".format(model))
    
    # Also read deploymentMode from acs_system_config (different from k8-releases deploymentMode)
    system_config_files = cache.find_files("acs-checks/acs_system_config")
    deployment_mode = None
    if system_config_files:
        try:
            with open(system_config_files[0], 'r') as f:
                for line in f:
                    if 'deploymentMode:' in line:
                        deployment_mode = line.split(':', 1)[1].strip()
                        print("Found deploymentMode: {0}".format(deployment_mode))
                        break
        except Exception as e:
            print("[WARNING] Error reading deploymentMode from acs_system_config: {0}".format(str(e)))
    
    # Check if model is SE-VIRTUAL-DATA (case insensitive)
    if model.upper() == "SE-VIRTUAL-DATA":
        print("[PASS] ND is a virtual Data Node (model: {0})".format(model))
        return CheckResult.set_pass("vnd_app_large_check", "ND is a virtual Data Node")
    
    # Check if model is SE-VIRTUAL-APP (case insensitive)
    if model.upper() != "SE-VIRTUAL-APP":
        print("[PASS] ND is not SE-VIRTUAL-APP (model: {0})".format(model))
        return CheckResult.set_pass("vnd_app_large_check", "ND is not SE-VIRTUAL-APP")
    
    print("SE-VIRTUAL-APP detected - checking disk configuration")
    
    # Step 3: Check lvm-pvs for /dev/sdb1 atom0 with PSize ~1.5T
    lvm_pvs_files = cache.find_files("lvm-pvs")
    if not lvm_pvs_files:
        print("[WARNING] lvm-pvs file not found")
        return CheckResult.set_warning("vnd_app_large_check", "Unable to verify disk configuration")
    
    lvm_pvs_file = lvm_pvs_files[0]
    print("Checking lvm-pvs file: {0}".format(os.path.basename(lvm_pvs_file)))
    
    try:
        sdb1_atom0_found = False
        psize_value = None
        
        with open(lvm_pvs_file, 'r') as f:
            for line in f:
                line_stripped = line.strip()
                
                # Skip header and empty lines
                if not line_stripped or "PV" in line_stripped and "VG" in line_stripped:
                    continue
                
                # Look for /dev/sdb1 with atom0 VG
                if "/dev/sdb1" in line and "atom0" in line:
                    sdb1_atom0_found = True
                    parts = line_stripped.split()
                    
                    # Find PSize column (typically 5th column)
                    # Format: PV  VG  Fmt  Attr  PSize  PFree
                    if len(parts) >= 5:
                        psize_str = parts[4]
                        print("Found /dev/sdb1 atom0 with PSize: {0}".format(psize_str))
                        
                        # Parse PSize (e.g., "<1.50t", "499.87g")
                        psize_lower = psize_str.lower().replace('<', '').replace('>', '')
                        
                        # Convert to terabytes for comparison
                        if 't' in psize_lower:
                            psize_value = float(psize_lower.replace('t', ''))
                        elif 'g' in psize_lower:
                            psize_value = float(psize_lower.replace('g', '')) / 1024.0
                        
                        print("Parsed PSize: {0:.2f}T".format(psize_value if psize_value else 0))
                        break
        
        if not sdb1_atom0_found:
            print("[PASS] /dev/sdb1 atom0 not found in lvm-pvs")
            return CheckResult.set_pass("vnd_app_large_check", "/dev/sdb1 atom0 configuration not detected")
        
        # Check if PSize is in the App-Large range (around 1.4T to 1.6T)
        # Regular App is ~0.5T, Data Node is ~3T, App-Large is ~1.5T (unsupported)
        if psize_value and 1.40 <= psize_value <= 1.60:
            print("[INFO] vND SAN App-Large profile detected (PSize: {0:.2f}T in App-Large range)".format(psize_value))
            
            # Check if deploymentMode contains "ndfc"
            is_ndfc_deployment = deployment_mode and "ndfc" in deployment_mode.lower()
            
            if is_ndfc_deployment:
                # FAIL: SE-VIRTUAL-APP + ndfc deployment + 1.5T disk
                print("[FAIL] SE-VIRTUAL-APP with NDFC deployment and App-Large profile detected")
                return CheckResult.set_fail(
                    "vnd_app_large_check",
                    "vND SAN App-Large profile detected with NDFC deployment",
                    explanation=(
                        "vND SAN App is not supported with App-Large profile in NDFC deployments\n\n"
                        "  vND SAN App is only supported for the following types:\n"
                        "  - Regular App Node (16 vCPUs/64GB RAM/500GB Disk)\n"
                        "  - Data Node (32 vCPUs/128GB RAM/3TB Disk)"
                    ),
                    recommendation=(
                        "If you are upgrading to 4.1, restore the ND cluster from a backup onto a Regular App node (16 vCPUs/64GB RAM/500GB Disk)\n"
                        "  or Data Node (32 vCPUs/128GB RAM/3TB Disk) before proceeding with upgrade."
                    ),
                    reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/cisco-nexus-dashboard-deployment-guide-41x/nd-deploy-upgrade-41x.html#post-upgrade-tasks__section_vbs_1kz_jgc"
                )
            else:
                # WARNING: SE-VIRTUAL-APP + non-ndfc deployment + 1.5T disk
                print("[WARNING] SE-VIRTUAL-APP with Large profile requires profile conversion after upgrade")
                return CheckResult.set_warning(
                    "vnd_app_large_check",
                    "vND is Large Profile and requires profile conversion after upgrade",
                    explanation="vND Large Profile requires profile conversion after upgrade to ND 4.1 or later",
                    recommendation=(
                        "After upgrading to ND 4.1, convert the Large Profile to Regular App Node profile\n"
                        "  following the post-upgrade tasks documentation."
                    ),
                    reference="https://www.cisco.com/c/en/us/td/docs/dcn/nd/4x/deployment/cisco-nexus-dashboard-deployment-guide-41x/nd-deploy-upgrade-41x.html#post-upgrade-tasks__section_vbs_1kz_jgc"
                )
        else:
            print("[PASS] vND SAN App-Large profile not detected (PSize: {0:.2f}T not in App-Large range)".format(psize_value if psize_value else 0))
            return CheckResult.set_pass("vnd_app_large_check", "vND SAN App-Large profile not detected")
            
    except Exception as e:
        print("[WARNING] Error reading lvm-pvs file: {0}".format(str(e)))
        return CheckResult.set_warning("vnd_app_large_check", "Unable to verify disk configuration")

###############################################################
# Tech Support Functions
###############################################################

def get_techsupport_command(nd_version=None):
    """
    Get the appropriate tech support command based on ND version.
    For version 4.x and later: 'acs techsupport collect'
    For versions prior to 4.x: 'acs techsupport collect -s system'
    """
    if not nd_version:
        print("ND version not provided, using legacy command format")
        return "acs techsupport collect -s system"
    
    try:
        # Parse version to get major version number
        version_parts = nd_version.split('.')
        
        if len(version_parts) >= 1:
            major = int(version_parts[0])
            
            # version 4.x and later use new command
            if major >= 4:
                print("ND version {0} >= 4.x, using new command format".format(nd_version))
                return "acs techsupport collect"
            else:
                print("ND version {0} < 4.x, using legacy command format".format(nd_version))
                return "acs techsupport collect -s system"
        else:
            print("Could not parse ND version {0}, using legacy command format".format(nd_version))
            return "acs techsupport collect -s system"
            
    except Exception as e:
        print("Error parsing ND version {0}: {1}, using legacy command format".format(nd_version, str(e)))
        return "acs techsupport collect -s system"

def generate_techsupport(nd_version=None):
    """Generate a new tech support file"""
    print_section("Generating Tech Support on {0}".format(NODE_NAME))
    update_status("running", "Generating tech support", 10)
    
    # Get the appropriate tech support command based on ND version
    cmd = get_techsupport_command(nd_version)
    print("Using tech support command: {0}".format(cmd))
    
    try:
        print("Starting tech support collection (this may take 15-20 minutes)...")
        
        # Use subprocess directly for tech support to get better error handling
        if sys.version_info[0] < 3:
            # Python 2.7 approach
            process = subprocess.Popen(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate()
            
            # Convert bytes to string if needed
            if isinstance(stdout, bytes):
                stdout = stdout.decode('utf-8', errors='replace')
            if isinstance(stderr, bytes):
                stderr = stderr.decode('utf-8', errors='replace')
                
            output = stdout
            returncode = process.returncode
        else:
            # Python 3.x approach
            result = subprocess.run(
                cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=900,  # 15 minute timeout
                check=False
            )
            output = result.stdout
            stderr = result.stderr
            returncode = result.returncode
        
        # Check for immediate command failures
        if returncode != 0:
            print("[FAIL] Tech support command failed with return code {0}".format(returncode))
            print("Command output: {0}".format(output.strip()))
            print("Command error: {0}".format(stderr.strip()))
            
            # Check for specific error patterns that indicate immediate failure
            if "unrecognized arguments" in stderr or "error: unrecognized arguments" in output:
                print("[FAIL] Tech support command failed: Invalid command arguments")
                print("Error: {0}".format(stderr.strip()))
                print("This indicates the ND version detection may be incorrect or the command syntax has changed.")
                results["checks"]["techsupport"]["status"] = "FAIL"
                results["checks"]["techsupport"]["details"].append("Tech support command failed: Invalid arguments")
                update_status("error", "Tech support command failed: Invalid arguments", 70)
                return None
            elif "usage:" in stderr or "usage:" in output:
                print("[FAIL] Tech support command failed: Command usage error")
                print("Error: {0}".format(stderr.strip()))
                results["checks"]["techsupport"]["status"] = "FAIL"
                results["checks"]["techsupport"]["details"].append("Tech support command failed: Command usage error")
                update_status("error", "Tech support command failed: Command usage error", 70)
                return None
            else:
                print("[FAIL] Tech support command failed: {0}".format(stderr.strip()))
                results["checks"]["techsupport"]["status"] = "FAIL"
                results["checks"]["techsupport"]["details"].append("Tech support command failed: {0}".format(stderr.strip()))
                update_status("error", "Tech support command failed", 70)
                return None
        
        if "Started: TS collection" in output or "TS collection" in output:
            print("Tech support collection started successfully")
            print("Output: {0}".format(output.strip()))
            
            # Get the existing tech support files before we started
            # Match both exact node name and FQDN variants (ND 2.x uses FQDN in filename)
            existing_files = set(f for f in glob.glob("/techsupport/*-ts-{0}*.tgz".format(NODE_NAME))
                                 if os.path.basename(f).split('-ts-')[-1].startswith(NODE_NAME))
            
            # Get current timestamp to match with new tech support file
            current_time = datetime.datetime.now()
            timestamp_prefix = current_time.strftime("%Y-%m-%d")
            
            # Wait for the new tech support file to appear
            print("Waiting for tech support file to be generated...")
            update_status("running", "Waiting for tech support file generation", 15)
            max_wait_time = 600  # 10 minutes max wait (was 30 mins, reduced since we have better error detection)
            start_time = time.time()
            
            # Basic text indicator for waiting
            new_tech_file = None
            last_size = 0
            while time.time() - start_time < max_wait_time:
                # Add time-based progress percentage (from 15% to 70% over 20 minutes)
                elapsed = time.time() - start_time
                if elapsed < 1200:  # 20 minutes
                    progress = 15 + int(55 * elapsed / 1200)
                    update_status("running", "Waiting for tech support generation", progress)
                
                # Check for new tech support files
                current_files = set(f for f in glob.glob("/techsupport/*-ts-{0}*.tgz".format(NODE_NAME))
                                    if os.path.basename(f).split('-ts-')[-1].startswith(NODE_NAME))
                new_files = current_files - existing_files
                
                # Look for a file with today's timestamp that's growing in size
                for file in new_files:
                    if timestamp_prefix in file:
                        if new_tech_file is None or not os.path.exists(new_tech_file):
                            new_tech_file = file
                            last_size = os.path.getsize(file) if os.path.exists(file) else 0
                        else:
                            current_size = os.path.getsize(file)
                            if current_size > last_size:
                                last_size = current_size
                                new_tech_file = file
                
                # If we found a file and it hasn't grown in size for a while, it's probably done
                if new_tech_file and os.path.exists(new_tech_file):
                    if time.time() - os.path.getmtime(new_tech_file) > 60:  # No changes in last minute
                        break
                
                time.sleep(5)
            
            update_status("running", "Tech support file generated", 70)
            
            if new_tech_file and os.path.exists(new_tech_file):
                print("Tech support file generated: {0}".format(new_tech_file))
                return new_tech_file
            else:
                print("[WARNING] No new tech support file found after waiting")
                update_status("warning", "No new tech support found", 70)
                # Try to find any tech support file for this node
                candidates = [f for f in glob.glob("/techsupport/*-ts-{0}*.tgz".format(NODE_NAME))
                              if os.path.basename(f).split('-ts-')[-1].startswith(NODE_NAME)]
                if candidates:
                    # Sort by modification time, newest first
                    candidates.sort(key=lambda x: os.path.getmtime(x), reverse=True)
                    print("Using most recent tech support file: {0}".format(candidates[0]))
                    return candidates[0]
                else:
                    print("[FAIL] No tech support files found for {0}".format(NODE_NAME))
                    results["checks"]["techsupport"]["status"] = "FAIL"
                    results["checks"]["techsupport"]["details"].append("Failed to generate or find tech support files")
                    update_status("error", "Failed to find tech support files", 70)
                    return None
        else:
            print("[WARNING] Unexpected output from tech support command.")
            print("Expected: 'Started: TS collection' or similar")
            print("Actual output: {0}".format(output.strip()))
            if stderr and stderr.strip():
                print("Error output: {0}".format(stderr.strip()))
            results["checks"]["techsupport"]["status"] = "WARNING"
            results["checks"]["techsupport"]["details"].append("Unexpected output from tech support command: {0}".format(output.strip()))
            update_status("warning", "Unexpected output from tech support command", 70)
            return None
    except Exception as e:
        print("[FAIL] Error generating tech support: {0}".format(str(e)))
        results["checks"]["techsupport"]["status"] = "FAIL"
        results["checks"]["techsupport"]["details"].append("Error generating tech support: {0}".format(str(e)))
        update_status("error", "Error generating tech support: {0}".format(str(e)), 70)
        return None

def select_techsupport(specific_file=None):
    """Select an existing tech support file"""
    print_section("Selecting Tech Support on {0}".format(NODE_NAME))
    update_status("running", "Selecting tech support file", 10)
    
    # If a specific file is provided, use it
    if specific_file and os.path.exists(specific_file):
        print("Using specified tech support file: {0}".format(specific_file))
        update_status("running", "Selected tech support file: {0}".format(os.path.basename(specific_file)), 20)
        return specific_file
    
    # Otherwise, get all tech support files for this node
    # Match both exact node name and FQDN variants (e.g., NDO2.tgz and NDO2.domain.tgz)
    tech_files = [f for f in glob.glob("/techsupport/*-ts-{0}*.tgz".format(NODE_NAME))
                  if os.path.basename(f).split('-ts-')[-1].startswith(NODE_NAME)]
    
    if not tech_files:
        print("[FAIL] No tech support files found for {0}".format(NODE_NAME))
        results["checks"]["techsupport"]["status"] = "FAIL"
        results["checks"]["techsupport"]["details"].append("No tech support files found")
        update_status("error", "No tech support files found", 10)
        return None
    
    # Sort files by modification time, newest first
    tech_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
    
    # Select the newest file
    print("Using newest tech support file: {0}".format(tech_files[0]))
    update_status("running", "Selected tech support file: {0}".format(os.path.basename(tech_files[0])), 20)
    return tech_files[0]

def process_techsupport(tech_file):
    """Process tech support file"""
    print_section("Processing Tech Support on {0}".format(NODE_NAME))
    update_status("running", "Processing tech support file", 30)
    
    if not tech_file or not os.path.exists(tech_file):
        print("[FAIL] Tech support file not found: {0}".format(tech_file))
        results["checks"]["techsupport"]["status"] = "FAIL"
        results["checks"]["techsupport"]["details"].append("Tech support file not found")
        update_status("error", "Tech support file not found", 30)
        return
    
    # Create the node directory
    node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
    try:
        if sys.version_info[0] < 3:
            # Python 2.7 approach - no exist_ok parameter
            if not os.path.exists(node_dir):
                os.makedirs(node_dir)
        else:
            # Python 3.x approach
            os.makedirs(node_dir, exist_ok=True)
        print("Created directory {0}".format(node_dir))
    except Exception as e:
        print("[FAIL] Failed to create directory {0}: {1}".format(node_dir, str(e)))
        results["checks"]["techsupport"]["status"] = "FAIL"
        results["checks"]["techsupport"]["details"].append("Failed to create directory {0}".format(node_dir))
        update_status("error", "Failed to create directory: {0}".format(str(e)), 30)
        return
    
    # Extract the tech support file directly from source location to save space
    extract_techsupport_direct(tech_file, node_dir)

def check_tmp_space():
    """Check if there's enough space in /tmp before extraction"""
    print_section("Checking available space in /tmp on {0}".format(NODE_NAME))
    
    try:
        # Get available space in /tmp
        df_output = run_command("df -BM /tmp | tail -1")
        parts = df_output.split()
        
        if len(parts) >= 4:
            available_mb = int(parts[3].strip('M'))
            total_mb = int(parts[1].strip('M'))
            
            print("Total /tmp size: {0}MB, Available: {1}MB".format(total_mb, available_mb))
            
            # Check if we have at least 8GB available (to be safe)
            if available_mb < 8000:
                print("[WARNING] Low space in /tmp directory ({0}MB available)".format(available_mb))
                print("Techsupport extraction may fail if archive is large")
                return False
            else:
                print("[PASS] Sufficient space available in /tmp ({0}MB)".format(available_mb))
                return True
        else:
            print("[WARNING] Could not parse df output for /tmp")
            return False
    except Exception as e:
        print("[WARNING] Error checking /tmp space: {0}".format(str(e)))
        return False

@robust_check("techsupport")
def extract_techsupport_optimized(tech_file, node_dir):
    """OPTIMIZED: Direct extraction with 50% disk space savings and unified command execution"""
    file_name = os.path.basename(tech_file)
    
    print("OPTIMIZED: Direct tech support extraction from: {0}".format(tech_file))
    print("Saves 50% disk space by eliminating intermediate copy")
    update_status("running", "Optimized tech support extraction", 40)
    
    # Validate source file exists
    if not os.path.exists(tech_file):
        raise Exception("Tech support file {0} not found".format(tech_file))
    
    # Get file size for space verification
    tech_size = os.path.getsize(tech_file)
    tech_size_human = format_size(tech_size)
    print("Tech support size: {0}".format(tech_size_human))
    
    # Quick disk space check using unified command runner
    stdout, stderr, returncode = run_command_unified("df -B1 {0} | tail -1".format(shell_quote(node_dir)))
    if returncode == 0 and stdout:
        parts = stdout.split()
        if len(parts) >= 4:
            try:
                available_bytes = int(parts[3])
                if available_bytes < (tech_size * 2):
                    print("[WARNING] Low space: {0} available, need ~{1}".format(
                        format_size(available_bytes), format_size(tech_size * 2)))
            except (ValueError, IndexError):
                pass  # Continue anyway if space check fails
    
    # 1: Single-command extraction with error handling
    print("Extracting tech support (optimized path)...")
    extract_cmd = "cd {0} && tar -xzf {1} 2>/dev/null || tar -xf {1}".format(
        shell_quote(node_dir), shell_quote(tech_file))
    
    stdout, stderr, returncode = run_command_unified(extract_cmd, timeout=1800)
    
    if returncode != 0:
        # Fallback extraction method
        print("[WARNING] Primary extraction failed, trying fallback")
        fallback_cmd = "cd {0} && gzip -dc {1} | tar -xf -".format(
            shell_quote(node_dir), shell_quote(tech_file))
        stdout, stderr, returncode = run_command_unified(fallback_cmd, timeout=1800)
        
        if returncode != 0:
            raise Exception("All extraction methods failed: {0}".format(stderr))
    
    # 2: Check for nested logs.tgz and extract if present
    logs_path = "{0}/logs.tgz".format(node_dir)
    if os.path.exists(logs_path):
        print("Extracting nested logs.tgz...")
        logs_cmd = "cd {0} && tar -xzf logs.tgz 2>/dev/null || tar -xf logs.tgz".format(
            shell_quote(node_dir))
        run_command_unified(logs_cmd, timeout=600)  # Shorter timeout for logs
    
    # 3: Initialize file cache after extraction
    print("Building optimized file cache...")
    cache = FileCache(node_dir)
    
    # Verify extraction success by checking for common directories
    extracted_items = cache.find_files("*")  # Use cache instead of os.listdir
    if extracted_items:
        # Count directories vs files for better reporting
        dir_count = sum(1 for item in extracted_items if os.path.isdir(item))
        file_count = len(extracted_items) - dir_count
        
        print("[PASS] Extraction complete: {0} directories, {1} files".format(dir_count, file_count))
        print("Space saved: {0} (no intermediate copy)".format(tech_size_human))
        
        results["checks"]["techsupport"]["status"] = "PASS"
        results["checks"]["techsupport"]["details"].append(
            "Optimized extraction: {0} dirs, {1} files, saved {2}".format(
                dir_count, file_count, tech_size_human))
        update_status("running", "Optimized extraction completed", 50)
    else:
        print("[WARNING] Extraction completed but no content detected")
        results["checks"]["techsupport"]["details"].append("Extraction completed with empty result")

# Legacy function name for compatibility
def extract_techsupport_direct(tech_file, node_dir):
    """Legacy wrapper - redirects to optimized version"""
    return extract_techsupport_optimized(tech_file, node_dir)

# Extraction space guard. Field RCA: a 2.9 GB tech
# support held a logs.tgz that expands to more than 600 GB, so extracting it
# filled the node's 16 GB /tmp tmpfs. CRI-O 1.18 then leaked an empty
# /tmp/exec-process-* file on every exec probe, and the node needed manual cleanup.
EXTRACT_MIN_FREE_BYTES = 1024 ** 3
EXTRACT_MAX_FREE_BYTES = 4 * 1024 ** 3
EXTRACT_MIN_FREE_FRACTION = 0.10
EXTRACT_POLL_SECONDS = 0.5
EXTRACT_TIMEOUT_SECONDS = 1800
# Only these nested logs.tgz members are read by checks (CSCwm35992 sm logs).
NESTED_LOG_PREFIXES = ("logs/k8_infra/sm/",)
NESTED_LOG_MAX_SCAN_BYTES = 32 * 1024 ** 3
NESTED_LOG_COPY_CHUNK = 1024 * 1024


def _free_bytes(path):
    stats = os.statvfs(path)
    return stats.f_bavail * stats.f_frsize


def _extraction_reserve_bytes(path):
    """Free space that extraction must leave untouched on the working filesystem."""
    stats = os.statvfs(path)
    fraction = int(stats.f_blocks * stats.f_frsize * EXTRACT_MIN_FREE_FRACTION)
    return max(EXTRACT_MIN_FREE_BYTES, min(fraction, EXTRACT_MAX_FREE_BYTES))


def _kill_process_group(process):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except OSError:
            break
        deadline = time.time() + 5
        while process.poll() is None and time.time() < deadline:
            time.sleep(0.1)
        if process.poll() is not None:
            break
    if process.poll() is None:
        try:
            process.kill()
        except OSError:
            pass
    process.wait()


def _run_guarded_extraction(args, cwd, reserve_bytes, timeout=EXTRACT_TIMEOUT_SECONDS):
    """Run an extraction command in its own process group.

    The whole group is stopped when free space on cwd drops below reserve_bytes
    or the timeout expires. Returns (returncode, reason, stderr_tail), where
    reason is None, "space" or "timeout".
    """
    import threading
    import collections
    stderr_tail = collections.deque(maxlen=20)
    # Own process group (so the guard can stop tar and gzip together) but the
    # worker's session, so the controller's session-wide cleanup still reaches it.
    popen_kwargs = {"cwd": cwd, "stdout": open(os.devnull, "w"), "stderr": subprocess.PIPE,
                    "preexec_fn": os.setpgrp}
    process = subprocess.Popen(args, **popen_kwargs)

    def drain():
        for line in iter(process.stderr.readline, b""):
            stderr_tail.append(line.decode("utf-8", "replace"))

    reader = threading.Thread(target=drain)
    reader.daemon = True
    reader.start()
    deadline = time.time() + timeout
    reason = None
    try:
        while process.poll() is None:
            if _free_bytes(cwd) < reserve_bytes:
                reason = "space"
                break
            if time.time() > deadline:
                reason = "timeout"
                break
            time.sleep(EXTRACT_POLL_SECONDS)
    finally:
        if process.poll() is None:
            _kill_process_group(process)
        popen_kwargs["stdout"].close()
    reader.join(5)
    return process.returncode, reason, "".join(stderr_tail)


def _remove_node_dir_contents(node_dir, keep=None):
    keep = os.path.realpath(keep) if keep else None
    for entry in os.listdir(node_dir):
        path = os.path.join(node_dir, entry)
        real_path = os.path.realpath(path)
        if keep and (real_path == keep or keep.startswith(real_path + os.sep)):
            continue
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
        except OSError:
            pass


def _extract_nested_logs(node_dir, reserve_bytes):
    """Extract only the logs.tgz members that checks read, then delete logs.tgz.

    Returns None on success (or when there is no logs.tgz), otherwise a reason.
    """
    logs_path = os.path.join(node_dir, "logs.tgz")
    if not os.path.isfile(logs_path):
        return None
    scanned = 0
    extracted_any = False
    try:
        with tarfile.open(logs_path, "r|gz") as archive:
            for member in archive:
                in_scope = member.name.lstrip("./").startswith(NESTED_LOG_PREFIXES)
                # tar stores a directory's contents contiguously, so nothing after
                # the wanted subtree is needed; skipping the rest avoids reading
                # hundreds of GB of sparse-log zeros.
                if extracted_any and not in_scope:
                    break
                if member.isreg():
                    scanned += max(int(member.size), 0)
                if scanned > NESTED_LOG_MAX_SCAN_BYTES:
                    return "logs.tgz expands to more than {0}".format(
                        format_size(NESTED_LOG_MAX_SCAN_BYTES))
                try:
                    name = _safe_archive_member_name(member.name)
                except NDODumpArchiveError:
                    continue
                if not (member.isreg() and name.startswith(NESTED_LOG_PREFIXES)):
                    continue
                if _free_bytes(node_dir) - int(member.size) < reserve_bytes:
                    return "not enough free space in {0}".format(node_dir)
                destination = os.path.join(node_dir, *name.split("/"))
                parent = os.path.dirname(destination)
                if not os.path.isdir(parent):
                    os.makedirs(parent)
                source = archive.extractfile(member)
                with open(destination, "wb") as target:
                    shutil.copyfileobj(source, target, NESTED_LOG_COPY_CHUNK)
                os.utime(destination, (member.mtime, member.mtime))
                extracted_any = True
        return None
    except (tarfile.TarError, EOFError, IOError, OSError, zlib.error) as e:
        return "logs.tgz could not be read: {0}".format(e)
    finally:
        try:
            os.remove(logs_path)
        except OSError:
            pass


def extract_techsupport(node_dir, tech_file):
    """Extract a tech support into node_dir without filling the working filesystem.

    The archive is read in place (no copy). The outer archive is extracted with
    tar under a free-space and time guard. From the nested logs.tgz only the
    members checks use are extracted, and logs.tgz is then deleted.
    """
    try:
        print("Extracting tech support file: {0}...".format(tech_file))
        update_status("running", "Extracting tech support archive", 50)

        if not os.path.isfile(tech_file):
            print("[FAIL] Tech support file {0} not found".format(tech_file))
            results["checks"]["techsupport"]["status"] = "FAIL"
            results["checks"]["techsupport"]["details"].append("Tech support file {0} not found".format(tech_file))
            update_status("error", "Tech support file not found for extraction", 50)
            return

        # tar runs with cwd=node_dir; local mode (ND 4.1.x) passes the archive relative to the worker's cwd.
        tech_file = os.path.abspath(tech_file)
        tech_size = os.path.getsize(tech_file)
        reserve = _extraction_reserve_bytes(node_dir)
        print("Tech support file size: {0}; {1} free in {2}; extraction stops below {3} free".format(
            format_size(tech_size), format_size(_free_bytes(node_dir)), node_dir, format_size(reserve)))

        returncode, reason, stderr_tail = _run_guarded_extraction(
            ["tar", "-xzf", tech_file], node_dir, reserve)
        if returncode != 0 and reason is None:
            print("[WARNING] Complete extraction failed, trying alternative method")
            _remove_node_dir_contents(node_dir, tech_file)
            returncode, reason, stderr_tail = _run_guarded_extraction(
                ["tar", "-xf", tech_file], node_dir, reserve)

        if reason is not None:
            _remove_node_dir_contents(node_dir, tech_file)
            if reason == "space":
                detail = ("Tech support extraction stopped to keep at least {0} free in {1}; "
                          "checks that read the tech support could not be performed".format(
                              format_size(reserve), node_dir))
            else:
                detail = ("Tech support extraction did not finish within {0} seconds; "
                          "checks that read the tech support could not be performed".format(
                              EXTRACT_TIMEOUT_SECONDS))
            print("[WARNING] {0}".format(detail))
            results["checks"]["techsupport"]["status"] = "WARNING"
            results["checks"]["techsupport"]["details"].append(detail)
            update_status("running", "Tech support extraction stopped", 60)
            return

        if returncode != 0:
            _remove_node_dir_contents(node_dir, tech_file)
            print("[FAIL] All extraction methods failed: {0}".format(stderr_tail.strip()))
            results["checks"]["techsupport"]["status"] = "FAIL"
            results["checks"]["techsupport"]["details"].append("Failed to extract tech support")
            update_status("error", "Failed to extract tech support", 60)
            return

        extracted_dirs = [entry for entry in os.listdir(node_dir)
                          if os.path.isdir(os.path.join(node_dir, entry))]
        if not extracted_dirs:
            print("[FAIL] No directories found after extraction")
            results["checks"]["techsupport"]["status"] = "FAIL"
            results["checks"]["techsupport"]["details"].append("No directories found after extraction")
            update_status("error", "No directories found after extraction", 60)
            return

        print("[PASS] Successfully extracted tech support with {0} directories".format(len(extracted_dirs)))

        operation = "select"
        if len(sys.argv) > 1:
            operation = sys.argv[1]
        if operation == "generate":
            results["checks"]["techsupport"]["details"] = ["Tech support generated and extracted successfully"]
        else:
            results["checks"]["techsupport"]["details"] = ["Tech support extracted successfully"]

        nested_problem = _extract_nested_logs(node_dir, reserve)
        if nested_problem:
            detail = ("Nested logs.tgz was not extracted ({0}); checks that read node logs "
                      "could not be performed".format(nested_problem))
            print("[WARNING] {0}".format(detail))
            results["checks"]["techsupport"]["status"] = "WARNING"
            results["checks"]["techsupport"]["details"].append(detail)

        update_status("running", "Tech support extraction complete", 90)

    except Exception as e:
        print("[FAIL] Error extracting tech support file: {0}".format(str(e)))
        results["checks"]["techsupport"]["status"] = "FAIL"
        results["checks"]["techsupport"]["details"].append("Error extracting tech support file: {0}".format(str(e)))
        update_status("error", "Error extracting tech support file: {0}".format(str(e)), 70)

NDO_DUMP_SUFFIX = (
    "data", "services", "app_logs", "cisco-mso-mso-logging", "ndomongodump"
)
NDO_DUMP_SHORT_SUFFIX = (
    "cisco-mso-mso-logging", "ndomongodump"
)
NDO_DUMP_SUFFIXES = (
    NDO_DUMP_SUFFIX,
    (
        "data", "services", "app_logs", "cisco-mso-mso-logging",
        "ndo", "mongodump",
    ),
    NDO_DUMP_SHORT_SUFFIX,
    ("cisco-mso-mso-logging", "ndo", "mongodump"),
)
NDO_ARCHIVE_MAX_MEMBERS = 250000
NDO_ARCHIVE_MAX_EXPANDED_BYTES = 500 * 1024 * 1024 * 1024
NDO_ARCHIVE_READ_CHUNK = 1024 * 1024


class NDODumpArchiveError(RuntimeError):
    """Safe nested NDO archive validation failure."""


class _BudgetedArchiveStream(object):
    """Account for each byte reached in one decompressed tar stream."""

    def __init__(self, stream, budget):
        self._stream = stream
        self._budget = budget
        self._accounted_until = 0

    def tell(self):
        position = self._stream.tell()
        if position < 0:
            raise NDODumpArchiveError("Invalid nested archive")
        return position

    def _bounded_read_size(self, position, requested):
        remaining = (
            NDO_ARCHIVE_MAX_EXPANDED_BYTES - self._budget["bytes"]
        )
        if remaining < 0:
            raise NDODumpArchiveError("Nested archive limit exceeded")
        # One byte beyond the limit is enough to prove the violation.  Never
        # pass a maliciously large tar read request through to gzip.
        safe_end = self._accounted_until + remaining + 1
        available = safe_end - position
        if available <= 0:
            raise NDODumpArchiveError("Nested archive limit exceeded")
        if requested is None or requested < 0:
            requested = NDO_ARCHIVE_READ_CHUNK
        return min(requested, NDO_ARCHIVE_READ_CHUNK, available)

    def _charge_through(self, end_position):
        if end_position <= self._accounted_until:
            return
        self._budget["bytes"] += (
            end_position - self._accounted_until
        )
        self._accounted_until = end_position
        if self._budget["bytes"] > NDO_ARCHIVE_MAX_EXPANDED_BYTES:
            raise NDODumpArchiveError("Nested archive limit exceeded")

    def read(self, size=-1):
        try:
            requested = int(size)
        except (TypeError, ValueError, OverflowError):
            raise NDODumpArchiveError("Invalid nested archive")
        if requested == 0:
            return self._stream.read(0)
        position = self.tell()
        read_size = self._bounded_read_size(position, requested)
        data = self._stream.read(read_size)
        if data is None or len(data) > read_size:
            raise NDODumpArchiveError("Invalid nested archive")
        self._charge_through(position + len(data))
        return data

    def seek(self, offset, whence=os.SEEK_SET):
        try:
            offset = int(offset)
        except (TypeError, ValueError, OverflowError):
            raise NDODumpArchiveError("Invalid nested archive")

        current = self.tell()
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = current + offset
        elif whence == os.SEEK_END:
            while self.read(NDO_ARCHIVE_READ_CHUNK):
                pass
            target = self.tell() + offset
        else:
            raise NDODumpArchiveError("Invalid nested archive")
        if target < 0:
            raise NDODumpArchiveError("Invalid nested archive")

        if target <= self._accounted_until:
            self._stream.seek(target, os.SEEK_SET)
            return self.tell()

        # Seeking forward on GzipFile decompresses the skipped range.  Advance
        # via bounded reads so skipped headers, payloads, and padding are both
        # validated and charged without an unbounded allocation.
        if current != self._accounted_until:
            self._stream.seek(self._accounted_until, os.SEEK_SET)
        while self.tell() < target:
            distance = target - self.tell()
            data = self.read(min(distance, NDO_ARCHIVE_READ_CHUNK))
            if not data:
                raise NDODumpArchiveError("Truncated nested archive")
        return self.tell()

    def readable(self):
        return True

    def seekable(self):
        return True


def _valid_ndo_timestamp(value):
    """Return whether value is a calendar-valid NDO dump timestamp."""
    if not re.match(r"^[0-9]{14}$", value):
        return False
    try:
        datetime.datetime.strptime(value, "%Y%m%d%H%M%S")
        return True
    except ValueError:
        return False


def _is_expected_ndo_parent(path):
    """Return whether path ends with the exact NDO dump parent suffix."""
    parts = tuple(os.path.normpath(path).split(os.sep))
    for suffix in NDO_DUMP_SUFFIXES:
        if len(parts) >= len(suffix) and parts[-len(suffix):] == suffix:
            return True
    return False


def _regular_ndo_collection_files(dump_dir):
    """List direct regular, non-symlink NDO collection files."""
    collection_files = []
    for name in sorted(os.listdir(dump_dir)):
        path = os.path.join(dump_dir, name)
        if not fnmatch.fnmatch(name, "msc_*.json"):
            continue
        path_stat = os.lstat(path)
        if not stat.S_ISREG(path_stat.st_mode):
            return []
        collection_files.append(path)
    return collection_files


def _safe_archive_member_name(name):
    """Return a normalized POSIX archive name or reject unsafe syntax."""
    if not isinstance(name, string_types) or not name:
        raise NDODumpArchiveError("Invalid nested archive")
    normalized = name.replace("\\", "/")
    if (normalized.startswith("/") or "\x00" in normalized
            or re.match(r"^[A-Za-z]:", normalized)):
        raise NDODumpArchiveError("Invalid nested archive")
    if normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    parts = []
    for part in normalized.split("/"):
        if part == "..":
            raise NDODumpArchiveError("Invalid nested archive")
        if part in ("", "."):
            continue
        parts.append(part)
    if not parts:
        return "."
    return "/".join(parts)


def _validate_archive_link(member, member_name):
    """Reject link targets that can resolve outside the archive namespace."""
    target = member.linkname
    if not isinstance(target, string_types) or not target:
        raise NDODumpArchiveError("Invalid nested archive")
    normalized = target.replace("\\", "/")
    if (normalized.startswith("/") or "\x00" in normalized
            or re.match(r"^[A-Za-z]:", normalized)):
        raise NDODumpArchiveError("Invalid nested archive")

    if member.issym():
        resolved = member_name.split("/")[:-1]
    else:
        # Tar hardlink names are relative to the archive root.
        resolved = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise NDODumpArchiveError("Invalid nested archive")
            resolved.pop()
            continue
        resolved.append(part)


def _validate_archive_members(archive, budget):
    """Validate every member within the shared decompressed-stream budget."""
    validated = []
    seen_names = set()
    while True:
        try:
            member = archive.next()
        except Exception:
            raise NDODumpArchiveError("Invalid nested archive")
        if member is None:
            break
        name = _safe_archive_member_name(member.name)
        if name in seen_names:
            raise NDODumpArchiveError("Ambiguous nested archive")
        seen_names.add(name)

        if member.ischr() or member.isblk() or member.isfifo():
            raise NDODumpArchiveError("Invalid nested archive")
        if member.issym() or member.islnk():
            _validate_archive_link(member, name)
        elif not (member.isreg() or member.isdir()):
            raise NDODumpArchiveError("Invalid nested archive")

        budget["members"] += 1
        if budget["members"] > NDO_ARCHIVE_MAX_MEMBERS:
            raise NDODumpArchiveError("Nested archive limit exceeded")
        if member.isreg():
            try:
                declared_size = int(member.size)
            except (TypeError, ValueError, OverflowError):
                raise NDODumpArchiveError("Invalid nested archive")
            if declared_size < 0:
                raise NDODumpArchiveError("Invalid nested archive")
            if declared_size > (
                    NDO_ARCHIVE_MAX_EXPANDED_BYTES - budget["bytes"]
            ):
                raise NDODumpArchiveError("Nested archive limit exceeded")
        validated.append((member, name))
    return validated


def _copy_archive_member(archive, member, destination=None):
    """Read exactly one regular member, optionally into a private file."""
    source = None
    try:
        source = archive.extractfile(member)
        if source is None:
            raise NDODumpArchiveError("Invalid nested archive")
        remaining = int(member.size)
        while remaining:
            data = source.read(min(NDO_ARCHIVE_READ_CHUNK, remaining))
            if not data:
                raise NDODumpArchiveError("Truncated nested archive")
            remaining -= len(data)
            if destination is not None:
                destination.write(data)
        if source.read(1):
            raise NDODumpArchiveError("Invalid nested archive")
    except NDODumpArchiveError:
        raise
    except Exception:
        raise NDODumpArchiveError("Invalid nested archive")
    finally:
        if source is not None:
            source.close()


def _verify_archive_payloads(archive, validated):
    """Drain every regular member so corrupt/truncated payloads are rejected."""
    for member, _name in validated:
        if member.isreg():
            _copy_archive_member(archive, member)


def _verify_archive_stream_end(archive, budget):
    """Read the rest of the decompressed stream through its bounded wrapper."""
    try:
        while True:
            data = archive.fileobj.read(NDO_ARCHIVE_READ_CHUNK)
            if not data:
                break
    except NDODumpArchiveError:
        raise
    except Exception:
        raise NDODumpArchiveError("Truncated nested archive")


@contextlib.contextmanager
def _open_regular_worker_file(path):
    """Open a regular, non-symlink worker file without following path swaps."""
    file_descriptor = None
    file_object = None
    try:
        path_stat = os.lstat(path)
        if not stat.S_ISREG(path_stat.st_mode):
            raise NDODumpArchiveError("Invalid nested archive")
        file_descriptor = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        )
        opened_stat = os.fstat(file_descriptor)
        if (not stat.S_ISREG(opened_stat.st_mode)
                or (path_stat.st_dev, path_stat.st_ino)
                != (opened_stat.st_dev, opened_stat.st_ino)):
            raise NDODumpArchiveError("Invalid nested archive")
        file_object = os.fdopen(file_descriptor, "rb")
        file_descriptor = None
        yield file_object
    except NDODumpArchiveError:
        raise
    except Exception:
        raise NDODumpArchiveError("Invalid nested archive")
    finally:
        if file_object is not None:
            file_object.close()
        if file_descriptor is not None:
            os.close(file_descriptor)


@contextlib.contextmanager
def _open_validated_archive(path, budget):
    """Open, fully validate, and integrity-read a worker-owned archive."""
    archive = None
    gzip_stream = None
    with _open_regular_worker_file(path) as source:
        try:
            signature = source.read(2)
            source.seek(0, os.SEEK_SET)
            decompressed_stream = source
            if signature == b"\x1f\x8b":
                gzip_stream = gzip.GzipFile(fileobj=source, mode="rb")
                decompressed_stream = gzip_stream
            budgeted_stream = _BudgetedArchiveStream(
                decompressed_stream, budget
            )
            archive = tarfile.open(fileobj=budgeted_stream, mode="r:")
            validated = _validate_archive_members(archive, budget)
            _verify_archive_payloads(archive, validated)
            _verify_archive_stream_end(archive, budget)
            yield archive, validated
        except NDODumpArchiveError:
            raise
        except Exception:
            raise NDODumpArchiveError("Invalid nested archive")
        finally:
            if archive is not None:
                archive.close()
            if gzip_stream is not None:
                gzip_stream.close()


def _new_private_stage_file(stage_dir, suffix):
    """Create a unique mode-0600 file inside the private NDO stage."""
    for _attempt in range(10):
        path = os.path.join(
            stage_dir, ".{0}{1}".format(uuid.uuid4().hex, suffix)
        )
        file_descriptor = None
        created = False
        try:
            file_descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            created = True
            os.fchmod(file_descriptor, 0o600)
            file_object = os.fdopen(file_descriptor, "wb")
            file_descriptor = None
            return path, file_object
        except OSError as exc:
            if file_descriptor is not None:
                try:
                    os.close(file_descriptor)
                except OSError:
                    pass
            if created:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if not created and exc.errno == errno.EEXIST:
                continue
            raise NDODumpArchiveError("Nested archive staging failed")
        except Exception:
            if file_descriptor is not None:
                try:
                    os.close(file_descriptor)
                except OSError:
                    pass
            if created:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise NDODumpArchiveError("Nested archive staging failed")
    raise NDODumpArchiveError("Nested archive staging failed")


def _nested_dump_descriptor(name):
    """Return (recognized, valid timestamp) for a known inner dump archive."""
    parts = tuple(name.split("/"))
    for suffix in NDO_DUMP_SUFFIXES:
        needed = len(suffix) + 2
        if len(parts) < needed or parts[-needed:-2] != suffix:
            continue
        directory = parts[-2]
        archive_name = parts[-1]
        if not directory.startswith("mso_db_json_"):
            return True, None
        # Direct unified exports use this directory as their collection root.
        # It is not an attempted inner archive and must be left for
        # _direct_nested_collection_descriptor below.
        if archive_name == "backup":
            return False, None
        timestamp = directory[len("mso_db_json_"):]
        if archive_name != directory + ".tar.gz":
            return True, None
        if not _valid_ndo_timestamp(timestamp):
            return True, None
        return True, timestamp
    return False, None


def _direct_nested_collection_descriptor(name):
    """Describe a collection JSON stored directly in unified app_logs.tgz.

    ND 4.1.1+ techsupport can retain the JSON export directly below
    ``ndomongodump/mso_db_json_<timestamp>/backup`` instead of retaining a
    second ``mso_db_json_<timestamp>.tar.gz`` archive.  Do not use the short
    suffixes here: the logging archive can contain a duplicate under ``logs``
    and only the canonical application-data path is the collection source.
    """
    parts = tuple(name.split("/"))
    direct_suffixes = NDO_DUMP_SUFFIXES[:2]
    for suffix in direct_suffixes:
        needed = len(suffix) + 3
        if len(parts) < needed or parts[-needed:-3] != suffix:
            continue
        directory, backup_directory, collection_name = parts[-3:]
        if not directory.startswith("mso_db_json_"):
            return True, None, None
        timestamp = directory[len("mso_db_json_"):]
        if backup_directory != "backup" or not _valid_ndo_timestamp(timestamp):
            return True, None, None
        # The export also contains service records under backup/mno-*/.  They
        # are not validator collections and must not turn a valid dump into an
        # archive error merely because they are directories.
        if not fnmatch.fnmatch(collection_name, "msc_*.json"):
            return False, None, None
        return True, timestamp, collection_name
    return False, None, None


def _inner_collection_output_name(name, timestamp):
    """Map an allowed direct/backup inner member to its output basename."""
    parts = name.split("/")
    expected_root = "mso_db_json_" + timestamp
    if parts and parts[0] == expected_root:
        parts = parts[1:]
    if len(parts) == 1:
        output_name = parts[0]
    elif len(parts) == 2 and parts[0] == "backup":
        output_name = parts[1]
    else:
        return None
    if not fnmatch.fnmatch(output_name, "msc_*.json"):
        return None
    return output_name


def _materialize_inner_dump(inner_path, timestamp, stage_dir, budget):
    """Validate an inner dump archive and materialize only collection JSON."""
    with _open_validated_archive(inner_path, budget) as opened:
        archive, validated = opened
        selected = []
        selected_names = set()
        for member, name in validated:
            output_name = _inner_collection_output_name(name, timestamp)
            if output_name is None:
                continue
            if not member.isreg() or output_name in selected_names:
                raise NDODumpArchiveError("Ambiguous nested archive")
            selected_names.add(output_name)
            selected.append((member, output_name))
        if not selected:
            return None

        candidate_root = tempfile.mkdtemp(
            prefix=".candidate_", dir=stage_dir
        )
        os.chmod(candidate_root, 0o700)
        dump_dir = os.path.join(
            candidate_root, "mso_db_json_" + timestamp
        )
        os.mkdir(dump_dir, 0o700)
        collection_paths = []
        for member, output_name in sorted(
                selected, key=lambda item: item[1]
        ):
            output_path = os.path.join(dump_dir, output_name)
            file_descriptor = os.open(
                output_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            output_file = os.fdopen(file_descriptor, "wb")
            try:
                os.fchmod(output_file.fileno(), 0o600)
                _copy_archive_member(archive, member, output_file)
                output_file.flush()
                os.fsync(output_file.fileno())
            finally:
                output_file.close()
            collection_paths.append(output_path)
        return dump_dir, collection_paths


def _materialize_direct_nested_dump(
        app_archive, timestamp, members, stage_dir
):
    """Copy a directly embedded unified JSON export into a private candidate."""
    candidate_root = tempfile.mkdtemp(prefix=".candidate_", dir=stage_dir)
    os.chmod(candidate_root, 0o700)
    dump_dir = os.path.join(candidate_root, "mso_db_json_" + timestamp)
    os.mkdir(dump_dir, 0o700)
    collection_paths = []
    for output_name, member in sorted(members.items()):
        output_path = os.path.join(dump_dir, output_name)
        file_descriptor = os.open(
            output_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        output_file = os.fdopen(file_descriptor, "wb")
        try:
            os.fchmod(output_file.fileno(), 0o600)
            _copy_archive_member(app_archive, member, output_file)
            output_file.flush()
            os.fsync(output_file.fileno())
        finally:
            output_file.close()
        collection_paths.append(output_path)
    return dump_dir, collection_paths


def _discover_app_log_archives(node_dir):
    """Find exact regular app_logs.tgz files without following symlink trees."""
    archives = []
    for current, directories, files in os.walk(node_dir):
        directories[:] = sorted(
            directory for directory in directories
            if not os.path.islink(os.path.join(current, directory))
        )
        if "app_logs.tgz" not in files:
            continue
        archive_path = os.path.join(current, "app_logs.tgz")
        archive_stat = os.lstat(archive_path)
        if not stat.S_ISREG(archive_stat.st_mode):
            raise NDODumpArchiveError("Invalid nested archive")
        archives.append(archive_path)
    return sorted(archives)


def _collect_nested_ndo_candidates(
        node_dir, stage_dir, budget
):
    """Return validated nested dump candidates and invalid-candidate count."""
    candidates = []
    invalid_count = 0
    for app_archive_path in _discover_app_log_archives(node_dir):
        private_inner_archives = []
        with _open_validated_archive(app_archive_path, budget) as opened:
            app_archive, validated = opened
            direct_members = {}
            for member, name in validated:
                recognized, timestamp = _nested_dump_descriptor(name)
                if recognized:
                    if not member.isreg():
                        raise NDODumpArchiveError("Invalid nested archive")
                    if timestamp is None:
                        invalid_count += 1
                    else:
                        inner_path, inner_file = _new_private_stage_file(
                            stage_dir, ".tar.gz"
                        )
                        try:
                            _copy_archive_member(app_archive, member, inner_file)
                            inner_file.flush()
                            os.fsync(inner_file.fileno())
                        finally:
                            inner_file.close()
                        private_inner_archives.append((timestamp, inner_path))
                    continue

                recognized, timestamp, collection_name = (
                    _direct_nested_collection_descriptor(name)
                )
                if not recognized:
                    continue
                if not member.isreg():
                    raise NDODumpArchiveError("Invalid nested archive")
                if timestamp is None:
                    invalid_count += 1
                    continue
                collections = direct_members.setdefault(timestamp, {})
                if collection_name in collections:
                    raise NDODumpArchiveError("Ambiguous nested archive")
                collections[collection_name] = member

            for timestamp, collections in sorted(direct_members.items()):
                dump_dir, collection_paths = _materialize_direct_nested_dump(
                    app_archive, timestamp, collections, stage_dir
                )
                candidates.append(
                    (
                        timestamp,
                        dump_dir,
                        collection_paths,
                        os.path.join(
                            "nested_app_logs", "mso_db_json_" + timestamp
                        ),
                    )
                )

        for timestamp, inner_path in private_inner_archives:
            materialized = _materialize_inner_dump(
                inner_path, timestamp, stage_dir, budget
            )
            if materialized is None:
                invalid_count += 1
                continue
            dump_dir, collections = materialized
            candidates.append(
                (
                    timestamp,
                    dump_dir,
                    collections,
                    os.path.join(
                        "nested_app_logs", "mso_db_json_" + timestamp
                    ),
                )
            )
    return candidates, invalid_count


def _normalized_error_type(exc):
    """Return a safe exception type without exposing exception details."""
    error_type = exc.__class__.__name__
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", error_type):
        return "Exception"
    return error_type


def _remove_private_ndo_stage(stage_dir, attempts=3):
    """Retry removal of the exact private stage and confirm it is gone."""
    for _attempt in range(attempts):
        if not os.path.lexists(stage_dir):
            return True
        try:
            stage_stat = os.lstat(stage_dir)
            if (not stat.S_ISDIR(stage_stat.st_mode)
                    or stat.S_ISLNK(stage_stat.st_mode)):
                return False
            shutil.rmtree(stage_dir)
        except OSError:
            pass
    return not os.path.lexists(stage_dir)


def _remove_published_ndo_artifact(
        artifact_path, artifact_identity, attempts=3
):
    """Remove only the verified artifact inode published by this collection."""
    for _attempt in range(attempts):
        if not os.path.lexists(artifact_path):
            return True
        try:
            artifact_stat = os.lstat(artifact_path)
            if (not stat.S_ISREG(artifact_stat.st_mode)
                    or (artifact_stat.st_dev, artifact_stat.st_ino)
                    != artifact_identity):
                return False
            os.unlink(artifact_path)
        except OSError:
            pass
    return not os.path.lexists(artifact_path)


def collect_ndo_dump(node_dir, output_dir, node_name):
    """Package the newest usable NDO JSON dump extracted from techsupport."""
    candidates = []
    invalid_count = 0
    stage_dir = None
    result_metadata = None
    published_artifact_path = None
    published_artifact_identity = None
    try:
        for current, directories, _files in os.walk(node_dir):
            if not _is_expected_ndo_parent(current):
                directories[:] = [
                    directory for directory in directories
                    if not os.path.islink(os.path.join(current, directory))
                ]
                continue
            for dirname in list(directories):
                if not dirname.startswith("mso_db_json_"):
                    continue
                timestamp = dirname[len("mso_db_json_"):]
                dump_dir = os.path.join(current, dirname)
                dump_stat = os.lstat(dump_dir)
                if (os.path.islink(dump_dir)
                        or not stat.S_ISDIR(dump_stat.st_mode)):
                    invalid_count += 1
                    continue
                collections = _regular_ndo_collection_files(dump_dir)
                if not _valid_ndo_timestamp(timestamp) or not collections:
                    invalid_count += 1
                    continue
                candidates.append(
                    (
                        timestamp,
                        dump_dir,
                        collections,
                        os.path.relpath(dump_dir, node_dir),
                    )
                )
            directories[:] = []

        stage_dir = tempfile.mkdtemp(
            prefix=".ndo_dump_stage_", dir=node_dir
        )
        os.chmod(stage_dir, 0o700)
        archive_budget = {"members": 0, "bytes": 0}
        nested_candidates, nested_invalid = _collect_nested_ndo_candidates(
            node_dir, stage_dir, archive_budget
        )
        candidates.extend(nested_candidates)
        invalid_count += nested_invalid

        seen_timestamps = set()
        for candidate in candidates:
            if candidate[0] in seen_timestamps:
                raise NDODumpArchiveError("Ambiguous nested archive")
            seen_timestamps.add(candidate[0])

        if not candidates:
            result_metadata = {
                "status": "MISSING",
                "candidate_count": 0,
                "invalid_candidate_count": invalid_count,
            }
            return result_metadata

        timestamp, dump_dir, collections, source_relative_path = sorted(
            candidates, key=lambda candidate: candidate[0]
        )[-1]
        safe_node = re.sub(r"[^A-Za-z0-9_.-]", "_", node_name) or "node"
        artifact_name = "{0}_ndo_db_json_{1}_{2}.tgz".format(
            safe_node, timestamp, uuid.uuid4().hex
        )
        legacy_partial_path = os.path.join(output_dir, artifact_name + ".part")
        if os.path.lexists(legacy_partial_path):
            if (not os.path.islink(legacy_partial_path)
                    and os.path.isdir(legacy_partial_path)):
                raise ValueError("Unsafe worker techsupport partial")
            try:
                os.unlink(legacy_partial_path)
            except OSError:
                if os.path.lexists(legacy_partial_path):
                    raise
        partial_path = os.path.join(
            output_dir,
            ".{0}.{1}.part".format(artifact_name, uuid.uuid4().hex),
        )
        artifact_path = os.path.join(output_dir, artifact_name)
        partial_fd = None
        partial_file = None
        publication_created = False
        publication_verified = False
        try:
            partial_fd = os.open(
                partial_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.fchmod(partial_fd, 0o600)
            partial_file = os.fdopen(partial_fd, "wb")
            partial_fd = None
            with tarfile.open(
                    fileobj=partial_file, mode="w:gz", dereference=False
            ) as archive:
                archive.add(
                    dump_dir,
                    arcname=os.path.basename(dump_dir),
                    recursive=False,
                )
                for path in collections:
                    archive.add(
                        path,
                        arcname=os.path.join(
                            os.path.basename(dump_dir), os.path.basename(path)
                        ),
                        recursive=False,
                    )
            partial_file.flush()
            os.fsync(partial_file.fileno())
            staged_stat = os.fstat(partial_file.fileno())
            # Keep the staged descriptor open across publication.  Python 2
            # cannot request linkat(AT_EMPTY_PATH), and /proc/self/fd linking
            # is not portable, so reject if either pathname stops naming the
            # inode that was actually written and synced.
            os.link(partial_path, artifact_path)
            publication_created = True
            published_stat = os.lstat(artifact_path)
            partial_stat = os.lstat(partial_path)
            if (not stat.S_ISREG(published_stat.st_mode)
                    or not stat.S_ISREG(partial_stat.st_mode)
                    or (published_stat.st_dev, published_stat.st_ino)
                    != (staged_stat.st_dev, staged_stat.st_ino)
                    or (partial_stat.st_dev, partial_stat.st_ino)
                    != (staged_stat.st_dev, staged_stat.st_ino)):
                raise ValueError("Unsafe worker techsupport artifact")
            os.unlink(partial_path)
            partial_file.close()
            partial_file = None
            publication_verified = True
            published_artifact_path = artifact_path
            published_artifact_identity = (
                published_stat.st_dev, published_stat.st_ino
            )
        finally:
            try:
                if partial_file is not None:
                    partial_file.close()
            finally:
                try:
                    if partial_fd is not None:
                        os.close(partial_fd)
                finally:
                    try:
                        if publication_created and not publication_verified:
                            try:
                                os.unlink(artifact_path)
                            except OSError:
                                pass
                    finally:
                        try:
                            os.unlink(partial_path)
                        except OSError:
                            pass

        result_metadata = {
            "status": "FOUND",
            "timestamp": timestamp,
            "source_relative_path": source_relative_path,
            "artifact_filename": artifact_name,
            "collection_file_count": len(collections),
            "candidate_count": len(candidates),
            "invalid_candidate_count": invalid_count,
        }
        return result_metadata
    except Exception as exc:
        result_metadata = {
            "status": "ERROR",
            "error_type": _normalized_error_type(exc),
            "candidate_count": len(candidates),
            "invalid_candidate_count": invalid_count,
        }
        return result_metadata
    finally:
        if stage_dir is not None:
            cleanup_confirmed = _remove_private_ndo_stage(stage_dir)
            if not cleanup_confirmed and result_metadata is not None:
                if (published_artifact_path is not None
                        and published_artifact_identity is not None):
                    _remove_published_ndo_artifact(
                        published_artifact_path,
                        published_artifact_identity,
                    )
                result_metadata.clear()
                result_metadata.update(
                    {
                        "status": "ERROR",
                        "error_type": "NDODumpStageCleanupError",
                        "candidate_count": len(candidates),
                        "invalid_candidate_count": invalid_count,
                    }
                )


def _clear_stale_node_dir(node_dir, tech_file):
    """Remove leftovers from earlier runs (stale extractions or NDO dumps).

    The selected tech support is kept when it already lives in node_dir.
    """
    real_node_dir = os.path.realpath(node_dir)
    if os.path.dirname(real_node_dir) != os.path.realpath(BASE_DIR):
        print("[WARNING] Not clearing {0}: not a direct child of {1}".format(node_dir, BASE_DIR))
        return
    keep = os.path.realpath(tech_file)
    for entry in os.listdir(real_node_dir):
        path = os.path.join(real_node_dir, entry)
        real_path = os.path.realpath(path)
        # Keep the selected archive and any directory that contains it.
        if real_path == keep or keep.startswith(real_path + os.sep):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)


def collect_ndo_dump_after_extraction(
        node_dir, output_dir, node_name, extraction_status
):
    """Collect an NDO dump only after techsupport extraction passes."""
    if extraction_status != "PASS":
        return {
            "status": "MISSING",
            "candidate_count": 0,
            "invalid_candidate_count": 0,
        }
    return collect_ndo_dump(node_dir, output_dir, node_name)

def save_results():
    """Save results to a JSON file"""
    temporary_path = "{0}.tmp.{1}".format(RESULTS_FILE, os.getpid())
    try:
        # Make parent directory if it doesn't exist
        if not os.path.exists(os.path.dirname(RESULTS_FILE)):
            os.makedirs(os.path.dirname(RESULTS_FILE))
            
        with open(temporary_path, 'w') as f:
            json.dump(results, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        if hasattr(os, "replace"):
            os.replace(temporary_path, RESULTS_FILE)
        else:
            if os.path.exists(RESULTS_FILE):
                os.remove(RESULTS_FILE)
            os.rename(temporary_path, RESULTS_FILE)
        print("\nResults saved to {0}".format(RESULTS_FILE))
        return True
    except Exception as e:
        try:
            if os.path.exists(temporary_path):
                os.remove(temporary_path)
        except Exception:
            pass
        print("Error saving results: {0}".format(str(e)))
        return False

def cleanup_processes():
    """Cleanup any leftover processes spawned by this script"""
    try:
        # Get our process ID
        our_pid = os.getpid()
        print("Cleaning up processes for PID {0}".format(our_pid))
        
        # First try to find any children directly using ps
        try:
            cmd = "ps -eo pid,ppid,stat,cmd | grep {0}".format(our_pid)
            
            if sys.version_info[0] < 3:
                # Python 2.7 approach
                process = subprocess.Popen(
                    cmd,
                    shell=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True
                )
                stdout, stderr = process.communicate()
                ps_output = stdout
            else:
                # Python 3.x approach
                ps_output = subprocess.run(
                    cmd,
                    shell=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    check=False
                ).stdout
            
            # Extract child PIDs
            child_pids = []
            for line in ps_output.strip().split('\n'):
                if str(our_pid) in line and "grep" not in line:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == str(our_pid):
                        child_pids.append(parts[0])
            
            # Try to terminate children
            for pid in child_pids:
                try:
                    print("Terminating child process {0}".format(pid))
                    if sys.version_info[0] < 3:
                        # Python 2.7 approach
                        kill_cmd = "kill -TERM {0}".format(pid)
                        subprocess.Popen(
                            kill_cmd, 
                            shell=True, 
                            stdout=subprocess.PIPE, 
                            stderr=subprocess.PIPE
                        ).communicate()
                    else:
                        # Python 3.x approach
                        subprocess.run(
                            "kill -TERM {0}".format(pid),
                            shell=True,
                            check=False,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE
                        )
                except:
                    pass
            
            # If there were children, wait briefly then check again
            if child_pids:
                time.sleep(1)
                
                # Check if any processes still need SIGKILL
                for pid in child_pids:
                    try:
                        proc_path = "/proc/{0}".format(pid)
                        if os.path.exists(proc_path):
                            print("Force killing child process {0}".format(pid))
                            if sys.version_info[0] < 3:
                                # Python 2.7 approach
                                kill_cmd = "kill -9 {0}".format(pid)
                                subprocess.Popen(
                                    kill_cmd, 
                                    shell=True, 
                                    stdout=subprocess.PIPE, 
                                    stderr=subprocess.PIPE
                                ).communicate()
                            else:
                                # Python 3.x approach
                                subprocess.run(
                                    "kill -9 {0}".format(pid),
                                    shell=True,
                                    check=False,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE
                                )
                    except:
                        pass
        except Exception as e:
            print("Error finding child processes: {0}".format(str(e)))
        
        # Do not issue system-wide pkill commands. The orchestrator tracks each
        # local worker's process group for timeout cleanup.
            
    except Exception as e:
        print("Error during process cleanup: {0}".format(str(e)))

class _WriteFailureTolerantStream(object):
    """Keep the worker running when its log file rejects writes (e.g. /tmp full)."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, data):
        try:
            return self._stream.write(data)
        except (IOError, OSError):
            return 0

    def flush(self):
        try:
            self._stream.flush()
        except (IOError, OSError):
            pass

    def __getattr__(self, name):
        return getattr(self._stream, name)


###############################################################
# Main Function
###############################################################

def main():
    """Main worker function using single extraction approach"""
    global NODE_NAME, RESULTS_FILE, STATUS_FILE, BASE_DIR, PRELOADED_COMMANDS
    signal.signal(signal.SIGINT, signal_handler)
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name)
        if not isinstance(stream, _WriteFailureTolerantStream):
            setattr(sys, stream_name, _WriteFailureTolerantStream(stream))

    # Optional argv[5]: override BASE_DIR so all output stays in a caller-specified
    # directory (used by the 4.1.x local-execution path to keep everything inside the
    # script's working directory instead of /tmp/ndpreupgradecheck).
    if len(sys.argv) > 5 and sys.argv[5].strip():
        BASE_DIR = sys.argv[5].strip()

    # Optional argv[6]: path to a JSON file containing pre-fetched live ND CLI outputs
    # (written by the orchestrator in 4.1.x mode before launching this worker).
    # Loading it populates PRELOADED_COMMANDS so live checks (version, node status,
    # ping, subnet) still work correctly even though we run on localhost.
    if len(sys.argv) > 6 and sys.argv[6].strip():
        live_data_file = sys.argv[6].strip()
        try:
            with open(live_data_file, 'r') as _ldf:
                PRELOADED_COMMANDS.update(json.load(_ldf))
            print("[INFO] Loaded pre-fetched live node data ({0} command(s))".format(len(PRELOADED_COMMANDS)))
        except Exception as _exc:
            print("[WARNING] Could not load live data file {0}: {1}".format(live_data_file, _exc))

    # Parse node name early if provided (fixes hostname=localhost issue)
    # This overrides the socket.gethostname() value if provided
    if len(sys.argv) > 4:
        NODE_NAME = sys.argv[4].strip()
        RESULTS_FILE = "{0}/{1}_results.json".format(BASE_DIR, NODE_NAME)
        STATUS_FILE = "{0}/{1}_status.json".format(BASE_DIR, NODE_NAME)
        results["node_name"] = NODE_NAME

    print("\nStarting Nexus Dashboard Pre-upgrade Validation on {0}".format(NODE_NAME))
    print("Running at {0}\n".format(datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')))

    try:
        # Create the base directory
        if sys.version_info[0] < 3:
            if not os.path.exists(BASE_DIR):
                os.makedirs(BASE_DIR)
        else:
            os.makedirs(BASE_DIR, exist_ok=True)

        # Check if we have enough space in the working area
        check_tmp_space()
        
        # Get tech support file
        operation = "select"
        tech_support_path = None
        
        # Parse command line arguments
        if len(sys.argv) > 1:
            operation = sys.argv[1]
            
        if len(sys.argv) > 2:
            tech_support_path = sys.argv[2]
        
        # Parse ND version if provided (for version-specific commands)
        nd_version = None
        if len(sys.argv) > 3:
            nd_version = sys.argv[3]
        
        # Process tech support based on command line argument
        tech_file = None
        # If a tech support path is provided, always use it (don't generate a new one)
        if tech_support_path:
            tech_file = select_techsupport(tech_support_path)
        elif operation == "generate":
            tech_file = generate_techsupport(nd_version)
        else:
            tech_file = select_techsupport(None)
        
        if not tech_file:
            update_status("error", "Failed to obtain tech support file", 0)
            results["checks"]["techsupport"]["status"] = "FAIL"
            results["checks"]["techsupport"]["details"] = ["Failed to obtain tech support file"]
            save_results()
            return 1
            
        # Process the tech support file (extract it completely)
        node_dir = "{0}/{1}".format(BASE_DIR, NODE_NAME)
        
        if sys.version_info[0] < 3:
            # Python 2.7 approach - no exist_ok parameter
            if not os.path.exists(node_dir):
                os.makedirs(node_dir)
        else:
            # Python 3.x approach
            os.makedirs(node_dir, exist_ok=True)
        
        # Leftovers from an interrupted run would otherwise mix into this run's checks.
        _clear_stale_node_dir(node_dir, tech_file)

        # Extract in place from the source archive: a copy in /tmp would only add
        # the archive's size to the extraction footprint.
        dest_path = tech_file
        extract_techsupport(node_dir, tech_file)
        if os.environ.get("ND_PREUPGRADE_COLLECT_NDO") == "1":
            results["ndo_dump"] = collect_ndo_dump_after_extraction(
                node_dir, BASE_DIR, NODE_NAME,
                results["checks"]["techsupport"]["status"]
            )
        
        try:
            # Run the checks - wrap each check in try-except to catch individual failures
            try:
                check_subnet_isolation()
            except Exception as e:
                print("[ERROR] Subnet isolation check failed: {0}".format(str(e)))
                results["checks"]["subnet_check"]["status"] = "FAIL"
                results["checks"]["subnet_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_ping_reachability()
            except Exception as e:
                print("[ERROR] Ping reachability check failed: {0}".format(str(e)))
                results["checks"]["ping_check"]["status"] = "FAIL"
                results["checks"]["ping_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_node_status()
            except Exception as e:
                print("[ERROR] Node status check failed: {0}".format(str(e)))
                results["checks"]["node_status"]["status"] = "FAIL"
                results["checks"]["node_status"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_disk_space(dest_path)
            except Exception as e:
                print("[ERROR] Disk space check failed: {0}".format(str(e)))
                results["checks"]["disk_space"]["status"] = "FAIL"
                results["checks"]["disk_space"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_pods(dest_path)
            except Exception as e:
                print("[ERROR] Pod status check failed: {0}".format(str(e)))
                results["checks"]["pod_status"]["status"] = "FAIL"
                results["checks"]["pod_status"]["details"] = ["Check failed: {0}".format(str(e))]
                
            check_dcnm_lic(dest_path)

            try:
                check_system_health(dest_path)
            except Exception as e:
                print("[ERROR] System health check failed: {0}".format(str(e)))
                results["checks"]["system_health"]["status"] = "FAIL"
                results["checks"]["system_health"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_nxos_discovery_service(dest_path)
            except Exception as e:
                print("[ERROR] NXOS Discovery Service check failed: {0}".format(str(e)))
                results["checks"]["nxos_discovery_service"]["status"] = "FAIL"
                results["checks"]["nxos_discovery_service"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_backup_failure(dest_path)
            except Exception as e:
                print("[ERROR] Backup failure check failed: {0}".format(str(e)))
                results["checks"]["backup_failure_check"]["status"] = "FAIL"
                results["checks"]["backup_failure_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_nameserver_duplicates(dest_path)
            except Exception as e:
                print("[ERROR] Nameserver duplicate check failed: {0}".format(str(e)))
                results["checks"]["nameserver_duplicate_check"]["status"] = "FAIL"
                results["checks"]["nameserver_duplicate_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_legacy_ndi_elasticsearch(dest_path)
            except Exception as e:
                print("[ERROR] Legacy NDI ElasticSearch check failed: {0}".format(str(e)))
                results["checks"]["legacy_ndi_elasticsearch_check"]["status"] = "FAIL"
                results["checks"]["legacy_ndi_elasticsearch_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_ntp_authentication(dest_path)
            except Exception as e:
                print("[ERROR] NTP Authentication check failed: {0}".format(str(e)))
                results["checks"]["ntp_auth_check"]["status"] = "FAIL"
                results["checks"]["ntp_auth_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_CA_CSCwm35992(dest_path)
            except Exception as e:
                print("[ERROR] Certificate check failed: {0}".format(str(e)))
                results["checks"]["certificate_check"]["status"] = "FAIL"
                results["checks"]["certificate_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_ISOs_CSCwn94394(dest_path)
            except Exception as e:
                print("[ERROR] ISO check failed: {0}".format(str(e)))
                results["checks"]["iso_check"]["status"] = "FAIL"
                results["checks"]["iso_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_lvm_pvs(dest_path)
            except Exception as e:
                print("[ERROR] LVM PVs check failed: {0}".format(str(e)))
                results["checks"]["lvm_pvs_check"]["status"] = "FAIL"
                results["checks"]["lvm_pvs_check"]["details"] = ["No empty Elasticsearch PVs found"]
                
            check_thindatalv(dest_path)

            try:
                check_persistent_ip_config(dest_path)
            except Exception as e:
                print("[ERROR] Persistent IP check failed: {0}".format(str(e)))
                results["checks"]["persistent_ip_check"]["status"] = "FAIL"
                results["checks"]["persistent_ip_check"]["details"] = ["Check failed: {0}".format(str(e))]
                
            try:
                check_atom0_nvme(dest_path)
            except Exception as e:
                print("[ERROR] NVME drive check failed: {0}".format(str(e)))
                results["checks"]["atom0_nvme_check"]["status"] = "WARNING"
                results["checks"]["atom0_nvme_check"]["details"] = ["Unable to verify NVME drive health"]
                
            try:
                check_atom0_vg(dest_path)
            except Exception as e:
                print("[ERROR] atom0 VG check failed: {0}".format(str(e)))
                results["checks"]["atom0_vg_check"]["status"] = "WARNING"
                results["checks"]["atom0_vg_check"]["details"] = ["Unable to verify if atom0 vg has >50G free space"]
                
            try:
                check_vnd_app_large(dest_path)
            except Exception as e:
                print("[ERROR] vND App-Large check failed: {0}".format(str(e)))
                results["checks"]["vnd_app_large_check"]["status"] = "WARNING"
                results["checks"]["vnd_app_large_check"]["details"] = ["Unable to verify vND App-Large profile"]

            try:
                check_cdb_secure_volume(dest_path)
            except Exception as e:
                print("[ERROR] CDB secure volume check failed: {0}".format(str(e)))
                results["checks"]["cdb_secure_volume_check"] = {
                    "status": "WARNING", "details": ["Unable to verify CDB secure volume expansion space: {0}".format(str(e))]}
                
        except Exception as e:
            print("[ERROR] One or more checks failed to complete: {0}".format(str(e)))
            # Mark remaining checks as FAIL if they haven't been run yet
            for check in results["checks"]:
                if not results["checks"][check]["details"]:
                    results["checks"][check]["status"] = "FAIL"
                    results["checks"][check]["details"] = ["Check did not run: {0}".format(str(e))]
        
        # Save results to file
        if not save_results():
            raise Exception("Failed to save validation results")
        update_status("complete", "All operations completed", 100)
        
        print("\nValidation complete on node {0}".format(NODE_NAME))
        return 0
    
    except Exception as e:
        print("Error in worker script: {0}".format(str(e)))
        logger = logging.getLogger(__name__)
        logger.error("Worker script error: {0}".format(str(e)))
        logger.debug("Full traceback: {0}".format(traceback.format_exc()))

        # For complete visibility during troubleshooting, conditionally print traceback
        if os.environ.get('ND_DEBUG') == '1':
            traceback.print_exc()
        
        # Mark all checks that didn't explicitly pass as failed
        for check in results["checks"]:
            if not results["checks"][check]["details"]:
                results["checks"][check]["status"] = "FAIL"
                results["checks"][check]["details"] = ["Check did not run due to script error: {0}".format(str(e))]
        
        update_status("error", "Error: {0}".format(str(e)), 0)
        save_results()
        return 1

    finally:
        cleanup_processes()

if __name__ == "__main__":
    sys.exit(main())
    
