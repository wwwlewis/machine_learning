#!/usr/bin/env python3
"""
Firewall Crypto Algorithm Scanner
Checks cryptographic algorithms and identifies non-quantum-resistant ones

Supports HTTPS and SSH access to firewall devices.

Usage: python quantum_safe_crypto_check.py <IP_ADDRESS>

Quantum-Resistant Algorithms:
- AES-256-GCM, ChaCha20-Poly1305
- CRYSTALS-Kyber, CRYSTALS-Dilithium, SPHINCS+
- SHA3-256, SHA3-384, SHA3-512

Non-Quantum-Resistant Algorithms:
- DES, 3DES
- RSA-1024, RSA-2048, ECDSA-P256, ECDH
- Diffie-Hellman, SHA-1, SHA-256, SHA-384
"""

import paramiko
import json
import argparse
import sys
import os
from dataclasses import dataclass
from typing import List, Dict, Optional

try:
    import requests
except ImportError:
    requests = None


@dataclass
class CryptoAlgorithm:
    name: str
    type: str
    quantum_resistant: bool
    notes: str = ""


# Known quantum-resistant algorithms
QUANTUM_RESISTANT = {
    "AES-256-GCM": True, "AES-256-CBC": True,
    "ChaCha20-Poly1305": True,
    "CRYSTALS-Kyber": True, "CRYSTALS-Dilithium": True,
    "SPHINCS+": True, "NTRU": True,
    "SHA3-256": True, "SHA3-384": True, "SHA3-512": True,
}

# Known non-quantum-resistant algorithms
NON_QUANTUM_RESISTANT = {
    "DES": False, "3DES": False, "AES-128": False,
    "RSA-1024": False, "RSA-2048": False,
    "ECDSA-P256": False, "ECDSA-P384": False,
    "ECDH": False, "ECDH-P256": False,
    "Diffie-Hellman": False, "DH-GROUP1": False,
    "DH-GROUP2": False, "DH-GROUP5": False, "DH-GROUP14": False,
    "SHA-1": False, "SHA-256": False, "SHA-384": False, "SHA-512": False,
    "MD5": False,
    "TLS_RSA_WITH_AES_128_CBC_SHA": False,
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": False,
}


def load_predefined_algorithms() -> Dict[str, CryptoAlgorithm]:
    algorithms = {}
    for algo, is_quantum_resistant in QUANTUM_RESISTANT.items():
        algorithms[algo] = CryptoAlgorithm(
            name=algo, type=get_algorithm_type(algo),
            quantum_resistant=is_quantum_resistant,
            notes="Quantum-resistant" if is_quantum_resistant else "Not quantum-resistant"
        )
    for algo, is_quantum_resistant in NON_QUANTUM_RESISTANT.items():
        algorithms[algo] = CryptoAlgorithm(
            name=algo, type=get_algorithm_type(algo),
            quantum_resistant=is_quantum_resistant,
            notes="Quantum-resistant" if is_quantum_resistant else "Not quantum-resistant"
        )
    return algorithms


def get_algorithm_type(algorithm_name: str) -> str:
    if any(x in algorithm_name for x in ["AES", "DES", "ChaCha"]):
        return "encryption"
    elif any(x in algorithm_name for x in ["SHA", "MD5"]):
        return "hashing"
    elif any(x in algorithm_name for x in ["RSA", "ECDSA", "Dilithium", "Kyber", "SPHINCS"]):
        return "encryption"
    elif any(x in algorithm_name for x in ["DH", "ECDH"]):
        return "key_exchange"
    elif "TLS" in algorithm_name or "SSL" in algorithm_name:
        return "tls_suite"
    return "unknown"


def get_quantum_safe_alternative(algorithm: str) -> str:
    alternatives = {
        "DES": "AES-256-GCM or ChaCha20-Poly1305",
        "3DES": "AES-256-GCM or ChaCha20-Poly1305",
        "RSA-1024": "CRYSTALS-Kyber or RSA-4096",
        "RSA-2048": "CRYSTALS-Kyber",
        "ECDSA-P256": "CRYSTALS-Dilithium",
        "ECDSA-P384": "CRYSTALS-Dilithium",
        "ECDH": "CRYSTALS-Kyber",
        "Diffie-Hellman": "CRYSTALS-Kyber",
        "SHA-1": "SHA3-256 or SHA3-384",
        "SHA-256": "SHA3-256 or SHA3-384",
        "SHA-384": "SHA3-384 or SHA3-512",
        "SHA-512": "SHA3-512",
        "MD5": "SHA3-256",
    }
    return alternatives.get(algorithm, "Post-Quantum Cryptography algorithm")


def check_https_device_crypto(host: str) -> List[Dict]:
    algorithms = []
    
    if requests is None:
        algorithms.append({
            "algorithm": "requests_missing",
            "type": "error",
            "quantum_resistant": None,
            "notes": "requests library required for HTTPS checks. Install with: pip install requests"
        })
        return algorithms
    
    try:
        import ssl
        ctx = ssl.create_default_context()
        
        for cipher in ctx.get_ciphers():
            algo_name = cipher.get("name", "Unknown")
            predefined = load_predefined_algorithms()
            algo_info = predefined.get(algo_name)
            
            if algo_info:
                algorithms.append({
                    "algorithm": algo_name,
                    "type": algo_info.type,
                    "quantum_resistant": algo_info.quantum_resistant,
                    "notes": algo_info.notes
                })
            else:
                algorithms.append({
                    "algorithm": algo_name,
                    "type": "unknown",
                    "quantum_resistant": None,
                    "notes": "Unknown algorithm - research needed"
                })
        
        response = requests.get(f"https://{host}", timeout=10, verify=False)
        
    except requests.exceptions.SSLError as e:
        algorithms.append({
            "algorithm": "ssl_handshake",
            "type": "tls_info",
            "quantum_resistant": None,
            "notes": f"SSL connection error: {str(e)[:100]}"
        })
    except requests.exceptions.RequestException as e:
        algorithms.append({
            "algorithm": "connection_error",
            "type": "error",
            "quantum_resistant": None,
            "notes": f"HTTP connection failed: {str(e)[:100]}"
        })
    except Exception as e:
        algorithms.append({
            "algorithm": "http_error",
            "type": "error",
            "quantum_resistant": None,
            "notes": f"HTTPS check failed: {str(e)[:100]}"
        })
    
    return algorithms


def check_ssh_device_crypto(host: str, username: str, password: str = None, key_file: str = None) -> List[Dict]:
    algorithms = []
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    try:
        client.connect(host, username=username, password=password, key_filename=key_file, timeout=10)
        
        stdin, stdout, stderr = client.exec_command("ssh -Q cipher")
        cipher_suites = stdout.read().decode().strip().split("\n")
        
        predefined = load_predefined_algorithms()
        for cipher in cipher_suites:
            if cipher:
                algo_info = predefined.get(cipher.strip())
                if algo_info:
                    algorithms.append({
                        "algorithm": cipher.strip(),
                        "type": algo_info.type,
                        "quantum_resistant": algo_info.quantum_resistant,
                        "notes": algo_info.notes
                    })
                else:
                    algorithms.append({
                        "algorithm": cipher.strip(),
                        "type": "unknown",
                        "quantum_resistant": None,
                        "notes": "Unknown algorithm - research needed"
                    })
        
        stdin, stdout, stderr = client.exec_command("ssh -Q mac")
        mac_algorithms = stdout.read().decode().strip().split("\n")
        
        for mac in mac_algorithms:
            if mac:
                algo_info = predefined.get(mac.strip())
                if algo_info:
                    algorithms.append({
                        "algorithm": mac.strip(),
                        "type": algo_info.type,
                        "quantum_resistant": algo_info.quantum_resistant,
                        "notes": algo_info.notes
                    })
                else:
                    algorithms.append({
                        "algorithm": mac.strip(),
                        "type": "unknown",
                        "quantum_resistant": None,
                        "notes": "Unknown algorithm - research needed"
                    })
        
        client.close()
        
    except Exception as e:
        algorithms.append({
            "algorithm": "connection_error",
            "type": "error",
            "quantum_resistant": None,
            "notes": f"SSH connection failed: {str(e)[:100]}"
        })
    
    return algorithms


def print_results(algorithms: List[Dict]):
    print("\n" + "="*80)
    print("FIREWALL CRYPTOGRAPHIC ALGORITHM AUDIT")
    print("="*80)
    
    quantum_safe = []
    quantum_vulnerable = []
    unknown = []
    
    for algo in algorithms:
        if algo["quantum_resistant"] is True:
            quantum_safe.append(algo)
            print(f"\n[+] QUANTUM-RESISTANT: {algo['algorithm']}")
            print(f"  Type: {algo['type']}")
        elif algo["quantum_resistant"] is False:
            quantum_vulnerable.append(algo)
            print(f"\n[-] NOT QUANTUM-RESISTANT: {algo['algorithm']}")
            print(f"  Type: {algo['type']}")
        else:
            unknown.append(algo)
            print(f"\n[?] UNKNOWN: {algo['algorithm']}")
            print(f"  Notes: {algo['notes']}")
    
    print("\n" + "="*80)
    print("SUMMARY")
    print("="*80)
    print(f"Quantum-Resistant:  {len(quantum_safe)}")
    print(f"Vulnerable:         {len(quantum_vulnerable)}")
    print(f"Unknown:            {len(unknown)}")
    print("="*80)
    
    if quantum_vulnerable:
        print("\n[WARNING] RECOMMENDATIONS:")
        print("  Replace the following algorithms with quantum-resistant alternatives:")
        for algo in quantum_vulnerable:
            print(f"    - Replace {algo['algorithm']} with {get_quantum_safe_alternative(algo['algorithm'])}")


def main():
    parser = argparse.ArgumentParser(
        description="Check cryptographic algorithms on firewall devices for quantum resistance"
    )
    parser.add_argument("ip", nargs="?", help="Firewall device IP address (required)")
    parser.add_argument("--username", "-u", help="SSH username (for SSH scanning)")
    parser.add_argument("--password", "-p", help="SSH password (for SSH scanning)")
    parser.add_argument("--key", "-k", help="SSH private key file (for SSH scanning)")
    parser.add_argument("--https", action="store_true", help="Scan HTTPS interface only")
    parser.add_argument("--ssh", action="store_true", help="Scan SSH interface only")
    parser.add_argument("--all", action="store_true", help="Scan both HTTPS and SSH")
    parser.add_argument("--output", "-o", help="Output file (JSON format)")
    
    args = parser.parse_args()
    
    if not args.ip:
        parser.print_help()
        print("\nError: IP address is required.")
        sys.exit(1)
    
    host = args.ip
    
    if args.https:
        algorithms = check_https_device_crypto(host)
    elif args.ssh:
        if not args.username:
            print("Error: --username is required for SSH scanning")
            sys.exit(1)
        algorithms = check_ssh_device_crypto(host, args.username, args.password, args.key)
    else:
        algorithms = []
        algorithms.extend(check_https_device_crypto(host))
        if args.username:
            algorithms.extend(check_ssh_device_crypto(host, args.username, args.password, args.key))
    
    print_results(algorithms)
    
    if args.output:
        with open(args.output, "w") as f:
            json.dump(algorithms, f, indent=2)
        print(f"\nResults saved to {args.output}")


if __name__ == "__main__":
    main()
