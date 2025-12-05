# Host Integrity Verification Client (DetectionV1.0)

This project implements a proof of concept Host Integrity Verification Client designed to detect Virtual Machine (VM) environments, Remote Access sessions, and other evasion techniques in real time. The application serves as an implementation for a research challenge focused on technical cheating vectors in online testing environments.

> **Note**: This is an early stage research project and represents the foundational architecture. Significant enhancements are planned to address advanced evasion and bypassing techniques, making the system more robust against sophisticated threats.

## Architectural Overview

The application is built as a Microsoft Foundation Class (MFC) Dialog Application on the Windows platform, utilizing C++ and the Windows API for low level system checks.

**Front End (UI Layer)**: Implemented by CDetectionV10Dlg, it provides a dashboard to display real time confidence scores, threat levels, and a detailed list of individual checks.

**Core Logic Layer**: All detection routines (e.g., DetectVMRegistry, DetectRDP) and the centralized scoring mechanism (ConfidenceScorer class) are housed here.

**Monitoring Mechanism**: A Windows timer is set to automatically run all detection checks every 5 seconds for constant real time monitoring.

## Core Detection Methodology

The system relies on a multi layered approach, combining several indicators into a single, weighted confidence score.

### VM Detection Techniques

The application searches for artifacts commonly left by virtualization software:

**System Artifacts**: The system checks for VM specific entries in Windows Registry (such as VBOX__ and VMWARE__) and looks for suspicious strings in SMBIOS data including "VMware", "VirtualBox", and "Hyper-V".

**Driver & Process Files**: The application scans for known VM driver files like vmmouse.sys and guest tool processes such as vmtoolsd.exe and vboxservice.exe.

**Hardware Indicators**: The system uses the CPUID instruction to check for the presence of a hypervisor. It also examines the first three octets of MAC addresses (OUI) against a list of known VM vendors including VMware and VirtualBox.

**Timing Analysis**: A basic timing attack check is performed to detect abnormal CPU cycle variance, which can indicate a virtualized or sandboxed environment.

### Remote Access & Evasion Detection

These checks focus on detecting unauthorized control or suspicious activity:

**Remote Session**: The application uses the Windows API (GetSystemMetrics with SM_REMOTESESSION) to check for an active Remote Desktop Protocol (RDP) session.

**Screen Sharing**: The system monitors the process list for common screen sharing and conferencing applications such as teamviewer.exe, anydesk.exe, and zoom.exe.

**Anti-Evasion**: The application checks if a debugger is attached to the process using IsDebuggerPresent(). It also looks for timing anomalies that might indicate sandbox interference.

## Confidence Scoring and Alerting

A Confidence Scoring mechanism aggregates the results of all individual detection checks into two separate final scores and threat levels: VM Detection and Remote Access Detection.

**Weighted Scoring**: Each successful detection adds a specific, predefined confidence point weight to the relevant total score. Weights vary based on the reliability and criticality of the artifact. For example, CPUID specific checks carry a high weight due to their accuracy.

**Threat Levels**: The total scores are translated into a severity level:

* **HIGH**: Represents a definitive threat (VM Confidence ≥70, Remote Confidence ≥60)
* **MEDIUM**: Indicates suspicious activity
* **LOW/NONE**: Indicates minimal or no threat

**Alerting**: The main UI alert message and status light update based on the highest calculated threat level. A HIGH threat displays "SECURITY THREAT DETECTED!" while MEDIUM shows "SUSPICIOUS ACTIVITY". The detailed list control tracks which specific check contributed to the final score, along with its individual severity and details.

## Current Limitations and Known Bypasses

As this is a foundational research prototype, several limitations exist:

* Basic registry and process checks can be spoofed by experienced users
* Simple timing analysis may produce false positives or be circumvented with careful configuration
* Current VM detection methods focus on common hypervisors but may miss newer or obscure virtualization technologies
* Screen sharing detection relies on known process names, which can be renamed or obfuscated
* The system does not yet implement memory integrity checks or kernel level validation

## Planned Enhancements

The following improvements are in development to create a more robust detection system:

### Advanced VM Detection

* Memory artifact analysis for hypervisor presence
* Hardware fingerprinting beyond basic CPUID checks
* ACPI and BIOS table validation
* GPU and peripheral device enumeration
* Nested virtualization detection

### Evasion Countermeasures

* Code integrity verification to detect hooking and patching
* Multi vector timing analysis with statistical anomaly detection
* Process hollowing and injection detection
* Registry monitoring for real time tampering detection
* Self integrity checks to prevent debugging and modification

### Enhanced Remote Access Detection

* Network traffic analysis for remote desktop protocols
* Hidden window and invisible application detection
* Clipboard monitoring for suspicious activity
* Input device validation to detect virtual keyboards and mice
* Screen capture detection beyond process enumeration

### Behavioral Analysis

* Machine learning models for anomaly detection
* User behavior profiling
* Application usage pattern analysis
* System call monitoring and validation

### Kernel Level Integration

* Kernel mode driver for deeper system inspection
* Protected process implementation
* Direct hardware access for unmediated checks
* Tamper resistant configuration storage

## Technical Requirements

* Windows operating system
* Microsoft Foundation Class (MFC) library support
* C++ compiler with Windows API access
* Administrator privileges recommended for full system access

## Research Goals

This project aims to explore:

* The effectiveness of multi layered detection approaches
* Trade offs between detection accuracy and performance overhead
* Methods to stay ahead of evolving evasion techniques
* Practical implementation challenges in real world deployment scenarios
* Balancing security rigor with user privacy considerations

## Use Cases

This tool is being developed for:

* Online testing platforms looking to verify test taker environment integrity
* Security researchers studying VM detection and anti evasion techniques
* Educational institutions implementing proctoring solutions
* Organizations requiring environment validation for sensitive applications

## Contributing to Research

This is an active research project, and insights from the security community are valuable. Areas of particular interest include:

* Novel VM detection techniques that are difficult to bypass
* Advanced timing and behavioral analysis methods
* Effective countermeasures against kernel level rootkits
* Performance optimization strategies for real time monitoring
* Ethical considerations in environment verification systems

## Disclaimer

This software is intended solely for research and educational purposes. It should be deployed only in environments where users have been informed and have consented to system monitoring. The developers assume no liability for misuse or deployment in unauthorized contexts.



