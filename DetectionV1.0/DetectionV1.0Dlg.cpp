// DetectionV1.0Dlg.cpp : implementation file

#include "pch.h"
#include "framework.h"
#include "DetectionV1.0.h"
#include "DetectionV1.0Dlg.h"
#include "afxdialogex.h"

// --- DETECTION INCLUDES ---
#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <TlHelp32.h>
#include <intrin.h>
#include <Iphlpapi.h> // Required for GetAdaptersAddresses

using namespace std;
#pragma comment(lib, "iphlpapi.lib")
#ifdef _DEBUG
#define new DEBUG_NEW
#endif

// ============================================================================
//  LOGIC CLASSES
// ============================================================================

struct DetectionResult {
	string checkName;
	bool detected;
	int confidencePoints;
	string details;
	string severity;
};

class ConfidenceScorer {
private:
	int totalVMScore = 0;
	int totalRemoteScore = 0;

	map<string, int> weights = {
		{"registry", 15}, {"files", 20}, {"processes", 25},
		{"cpuid_specific", 30}, {"cpuid_microsoft", 5},
		{"smbios", 25}, {"timing", 15}, {"mac_check", 25},
		{"rdp", 30}, {"screen_sharing", 35}, {"anti_debug", 20}
	};

public:
	void addVMDetection(const DetectionResult& result) {
		totalVMScore += result.confidencePoints;
	}

	void addRemoteDetection(const DetectionResult& result) {
		totalRemoteScore += result.confidencePoints;
	}

	int getVMConfidence() const { return min(100, totalVMScore); }
	int getRemoteConfidence() const { return min(100, totalRemoteScore); }

	string getVMThreatLevel() const {
		int conf = getVMConfidence();
		if (conf >= 70) return "HIGH";
		if (conf >= 40) return "MEDIUM";
		if (conf >= 20) return "LOW";
		return "NONE";
	}

	string getRemoteThreatLevel() const {
		int conf = getRemoteConfidence();
		if (conf >= 60) return "HIGH";
		if (conf >= 30) return "MEDIUM";
		if (conf >= 15) return "LOW";
		return "NONE";
	}

	int getWeight(const string& key) const {
		if (weights.count(key)) return weights.at(key);
		return 0;
	}
};

// ============================================================================
//  DETECTION FUNCTIONS
// ============================================================================

DetectionResult DetectVMRegistry(ConfidenceScorer& scorer) {
	DetectionResult result = { "VM Registry Check", false, 0, "", "" };
	const wchar_t* RegKeys[] = {
		L"HARDWARE\\ACPI\\DSDT\\VBOX__", L"HARDWARE\\ACPI\\DSDT\\VMWARE__", L"SOFTWARE\\VMware, Inc.\\VMware Tools"
	};

	for (const wchar_t* key : RegKeys) {
		HKEY hKey;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
			result.detected = true;
			result.confidencePoints = scorer.getWeight("registry");
			result.severity = "MEDIUM";
			result.details = "VM-specific registry key detected";
			RegCloseKey(hKey);
			return result;
		}
	}
	return result;
}
// VM File check function
DetectionResult DetectVMFiles(ConfidenceScorer& scorer) {
	DetectionResult result = { "VM Files Check", false, 0, "", "" };
	const wchar_t* VMFiles[] = {
		L"C:\\Windows\\System32\\drivers\\vmmouse.sys", L"C:\\Windows\\System32\\drivers\\VBoxMouse.sys"
	};

	for (const wchar_t* file : VMFiles) {
		if (GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES) {
			result.detected = true;
			result.confidencePoints = scorer.getWeight("files");
			result.severity = "HIGH";
			result.details = "VM driver file found";
			return result;
		}
	}
	return result;
}
// VM Process check function
DetectionResult DetectVMProcesses(ConfidenceScorer& scorer) {
	DetectionResult result = { "VM Process Check", false, 0, "", "" };
	const wchar_t* VMProcesses[] = { L"vmtoolsd.exe", L"vboxservice.exe", L"vboxtray.exe" };

	HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (Snapshot == INVALID_HANDLE_VALUE) return result;

	PROCESSENTRY32W pe32;
	pe32.dwSize = sizeof(PROCESSENTRY32W);

	if (Process32FirstW(Snapshot, &pe32)) {
		do {
			wstring proc = pe32.szExeFile;
			transform(proc.begin(), proc.end(), proc.begin(), ::tolower);
			for (const wchar_t* vmp : VMProcesses) {
				wstring target = vmp;
				transform(target.begin(), target.end(), target.begin(), ::tolower);
				if (proc == target) {
					result.detected = true;
					result.confidencePoints = scorer.getWeight("processes");
					result.severity = "HIGH";
					result.details = "VM guest tools process running";
					CloseHandle(Snapshot);
					return result;
				}
			}
		} while (Process32NextW(Snapshot, &pe32));
	}
	CloseHandle(Snapshot);
	return result;
}
// CPUID Hypervisor check function
DetectionResult DetectCPUIDHypervisor(ConfidenceScorer& scorer) {
	DetectionResult result = { "CPUID Hypervisor Check", false, 0, "", "" };
	int cpuInfo[4] = { 0 };
	__cpuid(cpuInfo, 1);

	// Check 31st bit of ECX
	if ((cpuInfo[2] & (1 << 31)) != 0) {
		int vendorInfo[4] = { 0 };
		__cpuid(vendorInfo, 0x40000000);
		char vendor[13] = { 0 };
		memcpy(vendor, &vendorInfo[1], 4);
		memcpy(vendor + 4, &vendorInfo[2], 4);
		memcpy(vendor + 8, &vendorInfo[3], 4);
		string vendorStr(vendor);

		if (vendorStr.find("Microsoft Hv") != string::npos) {
			result.confidencePoints = scorer.getWeight("cpuid_microsoft");
			result.severity = "LOW"; // Likely VBS or WSL
		}
		else {
			result.confidencePoints = scorer.getWeight("cpuid_specific");
			result.severity = "HIGH";
		}
		result.detected = true;
		result.details = "Hypervisor Vendor: " + vendorStr;
	}
	return result;
}
// Check SMBIOS for VM indicators
DetectionResult DetectSMBIOSCheck(ConfidenceScorer& scorer) {
	DetectionResult result = { "SMBIOS Artifacts Check", false, 0, "", "" };
	const wchar_t* smbiosPath[][2] = {
		{L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer"},
		{L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor"},
		{L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion"}
	};
	const wchar_t* vmStrings[] = {
		L"VMware", L"VirtualBox", L"VBOX", L"Hyper-V", L"Xen", L"QEMU", L"Parallels", L"KVM"
	};

	for (auto& path : smbiosPath) {
		HKEY hkey;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path[0], 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
			wchar_t val[256] = { 0 };
			DWORD size = sizeof(val);
			DWORD type = REG_SZ;
			if (RegQueryValueExW(hkey, path[1], NULL, &type, LPBYTE(val), &size) == ERROR_SUCCESS) {
				wstring valStr = val;
				transform(valStr.begin(), valStr.end(), valStr.begin(), ::tolower);
				for (const wchar_t* curr : vmStrings) {
					wstring vmStr = curr;
					transform(vmStr.begin(), vmStr.end(), vmStr.begin(), ::tolower);
					if (valStr.find(vmStr) != wstring::npos) {
						RegCloseKey(hkey);
						result.detected = true;
						result.confidencePoints = scorer.getWeight("smbios");
						result.severity = "HIGH";
						result.details = "SMBIOS String: " + string(valStr.begin(), valStr.end());
						return result;
					}
				}
			}
		}
		RegCloseKey(hkey);
	}
	return result;
}
// Timing Attack check function
DetectionResult DetectTimingAttackCheck(ConfidenceScorer& scorer) {
	DetectionResult result = { "Timing Anomaly Check", false, 0, "", "" };
	int susCnt = 0;
	const unsigned long long THRESHOLD = 3000;

	for (int i = 0; i < 10; i++) {
		unsigned long long start = __rdtsc();
		for (volatile int j = 0; j < 100; j++);
		unsigned long long end = __rdtsc();
		if ((end - start) > THRESHOLD) susCnt++;
	}

	if (susCnt > 5) {
		result.detected = true;
		result.confidencePoints = scorer.getWeight("timing");
		result.severity = "MEDIUM";
		result.details = "CPU cycle variance detected";
	}
	return result;
}

// MAC Address check function
DetectionResult DetectVMMACAddress(ConfidenceScorer& scorer) {
	DetectionResult result = { "MAC Vendor Check", false, 0, "", "" };

	// Known VM Vendor OUIs (First 3 octets)
	const string vm_mac_ouis[] = {
		"000569", // VMware
		"000C29", // VMware
		"005056", // VMware
		"080027", // VirtualBox
		"0003FF", // Hyper-V (Microsoft)
		"001C14", // Parallels
		"000F4B"  // Virtual PC
	};

	ULONG bufferSize = 0;
	
	if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &bufferSize) != ERROR_BUFFER_OVERFLOW) {
		return result; // Failed to get size
	}

	vector<char> adapterBuffer(bufferSize);
	PIP_ADAPTER_ADDRESSES pAdapterAddresses = (PIP_ADAPTER_ADDRESSES)adapterBuffer.data();

	if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, pAdapterAddresses, &bufferSize) == NO_ERROR) {
		for (PIP_ADAPTER_ADDRESSES pAdapter = pAdapterAddresses; pAdapter != NULL; pAdapter = pAdapter->Next) {
			if (pAdapter->PhysicalAddressLength == 6) { // Check for a standard 6-byte MAC address
				char macStr[7];
				sprintf_s(macStr, "%02X%02X%02X",
					pAdapter->PhysicalAddress[0], pAdapter->PhysicalAddress[1], pAdapter->PhysicalAddress[2]);

				string macPrefix = macStr;
				transform(macPrefix.begin(), macPrefix.end(), macPrefix.begin(), ::toupper);

				for (const auto& vm_oui : vm_mac_ouis) {
					if (macPrefix == vm_oui) {
						result.detected = true;
						result.confidencePoints = scorer.getWeight("mac_check");
						result.severity = "HIGH";
						result.details = "VM MAC OUI found: " + macPrefix;
						return result;
					}
				}
			}
		}
	}
	return result;
}
// Check for Remote Desktop Protocol (RDP) session
DetectionResult DetectRDP(ConfidenceScorer& scorer) {
	DetectionResult result = { "RDP Session Check", false, 0, "", "" };
	if (GetSystemMetrics(SM_REMOTESESSION)) {
		result.detected = true;
		result.confidencePoints = scorer.getWeight("rdp");
		result.severity = "HIGH";
		result.details = "Active RDP session detected";
	}
	return result;
}
// Check for Screen Sharing Applications
DetectionResult DetectScreenSharing(ConfidenceScorer& scorer) {
	DetectionResult result = { "Screen Sharing Process", false, 0, "", "" };
	const wchar_t* ssProcesses[] = {
		L"zoom.exe", L"teams.exe", L"discord.exe", L"slack.exe",
		L"skype.exe", L"webexmta.exe", L"gotomeeting.exe", L"obs64.exe",
		L"streamlabs obs.exe", L"anydesk.exe", L"teamviewer.exe"
	};

	HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (Snapshot == INVALID_HANDLE_VALUE) return result;

	PROCESSENTRY32W pe32;
	pe32.dwSize = sizeof(PROCESSENTRY32W);

	if (Process32FirstW(Snapshot, &pe32)) {
		do {
			wstring curr = pe32.szExeFile;
			transform(curr.begin(), curr.end(), curr.begin(), ::tolower);
			for (const wchar_t* ss : ssProcesses) {
				wstring process = ss;
				transform(process.begin(), process.end(), process.begin(), ::tolower);
				if (process == curr) {
					result.detected = true;
					result.confidencePoints = scorer.getWeight("screen_sharing");
					result.severity = "MEDIUM";
					result.details = "Screen sharing tool: " + string(curr.begin(), curr.end());
					CloseHandle(Snapshot);
					return result;
				}
			}
		} while (Process32NextW(Snapshot, &pe32));
	}
	CloseHandle(Snapshot);
	return result;
}

// Anti-Evasion Check
DetectionResult DetectTimingAntiDebug(ConfidenceScorer& scorer) {
	DetectionResult result = { "Anti-Debug Check", false, 0, "", "" };

	if (IsDebuggerPresent()) {
		result.detected = true;
		result.confidencePoints = 20; // High severity
		result.severity = "HIGH";
		result.details = "Debugger attached (IsDebuggerPresent)";
		return result;
	}

	LARGE_INTEGER start, end, frequency;
	QueryPerformanceFrequency(&frequency);
	QueryPerformanceCounter(&start);

	
	Sleep(50);

	QueryPerformanceCounter(&end);

	
	double elapsed_ms = (double)(end.QuadPart - start.QuadPart) * 1000.0 / frequency.QuadPart;

	// If 50ms task took longer than 200ms, it suggests execution interference.
	if (elapsed_ms > 200.0) {
		result.detected = true;
		result.confidencePoints = 15;
		result.severity = "MEDIUM";
		result.details = "Suspicious timing anomaly (Possible debugger or sandbox)";
	}
	return result;
}

// ============================================================================
//  MFC DIALOG IMPLEMENTATION
// ============================================================================

class CAboutDlg : public CDialogEx
{
public:
	CAboutDlg();
#ifdef AFX_DESIGN_TIME
	enum { IDD = IDD_ABOUTBOX };
#endif
protected:
	virtual void DoDataExchange(CDataExchange* pDX);
protected:
	DECLARE_MESSAGE_MAP()
};

CAboutDlg::CAboutDlg() : CDialogEx(IDD_ABOUTBOX) {}
void CAboutDlg::DoDataExchange(CDataExchange* pDX) { CDialogEx::DoDataExchange(pDX); }
BEGIN_MESSAGE_MAP(CAboutDlg, CDialogEx)
END_MESSAGE_MAP()

// --- MAIN DIALOG ---

CDetectionV10Dlg::CDetectionV10Dlg(CWnd* pParent /*=nullptr*/)
	: CDialogEx(IDD_DETECTIONV10_DIALOG, pParent)
	, m_statusMessage(_T(""))
	, m_statusLight(_T(""))
{
	m_hIcon = AfxGetApp()->LoadIcon(IDR_MAINFRAME);
}

void CDetectionV10Dlg::DoDataExchange(CDataExchange* pDX)
{
	CDialogEx::DoDataExchange(pDX);
	DDX_Control(pDX, IDC_REPORT_LIST, m_reportList);
	DDX_Text(pDX, IDC_MAIN_ALERT_MESSAGE, m_statusMessage);
	DDX_Text(pDX, IDC_STATUS_LIGHT, m_statusLight);
	DDX_Control(pDX, IDC_LAST_CHECK_TIME, m_lastCheckTime);
}

BEGIN_MESSAGE_MAP(CDetectionV10Dlg, CDialogEx)
	ON_WM_SYSCOMMAND()
	ON_WM_PAINT()
	ON_WM_QUERYDRAGICON()
	ON_WM_TIMER()
END_MESSAGE_MAP()

BOOL CDetectionV10Dlg::OnInitDialog()
{
	CDialogEx::OnInitDialog();

	// System Menu Init
	ASSERT((IDM_ABOUTBOX & 0xFFF0) == IDM_ABOUTBOX);
	ASSERT(IDM_ABOUTBOX < 0xF000);

	CMenu* pSysMenu = GetSystemMenu(FALSE);
	if (pSysMenu != nullptr)
	{
		BOOL bNameValid;
		CString strAboutMenu;
		bNameValid = strAboutMenu.LoadString(IDS_ABOUTBOX);
		ASSERT(bNameValid);
		if (!strAboutMenu.IsEmpty()) {
			pSysMenu->AppendMenu(MF_SEPARATOR);
			pSysMenu->AppendMenu(MF_STRING, IDM_ABOUTBOX, strAboutMenu);
		}
	}

	SetIcon(m_hIcon, TRUE);
	SetIcon(m_hIcon, FALSE);

	// --- SETUP LIST CONTROL ---
	m_reportList.SetExtendedStyle(LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
	m_reportList.InsertColumn(0, _T("Check Name"), LVCFMT_LEFT, 150);
	m_reportList.InsertColumn(1, _T("Score"), LVCFMT_LEFT, 50);
	m_reportList.InsertColumn(2, _T("Severity"), LVCFMT_LEFT, 80);
	m_reportList.InsertColumn(3, _T("Details"), LVCFMT_LEFT, 250);

	// --- START POLLING TIMER ---
	// Timer ID is 1, Interval is 5000ms (5 seconds)
	// This makes the application run RunAllDetectionChecks every 5 seconds.
	SetTimer(1, 5000, NULL);

	RunAllDetectionChecks();

	return TRUE;
}

void CDetectionV10Dlg::AddReportLine(CString checkName, int score, CString severity, CString details)
{
	int nIndex = m_reportList.InsertItem(m_reportList.GetItemCount(), checkName);
	CString scoreStr;
	scoreStr.Format(_T("%d"), score);
	m_reportList.SetItemText(nIndex, 1, scoreStr);
	m_reportList.SetItemText(nIndex, 2, severity);
	m_reportList.SetItemText(nIndex, 3, details);
}

void CDetectionV10Dlg::RunAllDetectionChecks()
{
	ConfidenceScorer scorer;
	m_reportList.DeleteAllItems();

	// --- VM DETECTIONS ---
	auto processCheck = [&](DetectionResult r) {
		if (r.detected) {
			scorer.addVMDetection(r);
			AddReportLine(CString(r.checkName.c_str()), r.confidencePoints, CString(r.severity.c_str()), CString(r.details.c_str()));
		}
		};
	
	processCheck(DetectVMRegistry(scorer));
	processCheck(DetectVMFiles(scorer));
	processCheck(DetectVMProcesses(scorer));
	processCheck(DetectCPUIDHypervisor(scorer));
	processCheck(DetectSMBIOSCheck(scorer));
	processCheck(DetectTimingAttackCheck(scorer));
	processCheck(DetectVMMACAddress(scorer));

	auto processRemote = [&](DetectionResult r) {
		if (r.detected) {
			// If anti-debug is triggered, use its specific weight
			if (r.checkName.find("Anti-Debug") != string::npos) {
				r.confidencePoints = scorer.getWeight("anti_debug");
			}
			scorer.addRemoteDetection(r);
			AddReportLine(CString(r.checkName.c_str()), r.confidencePoints, CString(r.severity.c_str()), CString(r.details.c_str()));
		}
		};
	processRemote(DetectRDP(scorer));
	processRemote(DetectScreenSharing(scorer));
	processRemote(DetectTimingAntiDebug(scorer));

	/// --- UPDATE SCORE TEXT BOXES ---
	CString vmConf, remoteConf, vmThreat, remoteThreat;
	vmConf.Format(_T("%d"), scorer.getVMConfidence());
	remoteConf.Format(_T("%d"), scorer.getRemoteConfidence());
	vmThreat = CString(scorer.getVMThreatLevel().c_str());
	remoteThreat = CString(scorer.getRemoteThreatLevel().c_str());

	SetDlgItemText(IDC_VM_CONFIDENCE, vmConf);
	SetDlgItemText(IDC_VM_THREAT, vmThreat);
	SetDlgItemText(IDC_REMOTE_CONFIDENCE, remoteConf);
	SetDlgItemText(IDC_REMOTE_THREAT, remoteThreat);

	// --- UPDATE DASHBOARD STATUS & TIMER ---

	CTime now = CTime::GetCurrentTime();
	m_lastCheckTime.SetWindowText(now.Format(_T("%Y-%m-%d %H:%M:%S")));

	if (scorer.getVMThreatLevel() == "HIGH" || scorer.getRemoteThreatLevel() == "HIGH")
	{
		m_statusMessage = _T("SECURITY THREAT DETECTED!");
		m_statusLight = _T("DANGER");
	}
	else if (scorer.getVMThreatLevel() == "MEDIUM" || scorer.getRemoteThreatLevel() == "MEDIUM")
	{
		m_statusMessage = _T("SUSPICIOUS ACTIVITY");
		m_statusLight = _T("WARN");
	}
	else
	{
		m_statusMessage = _T("SYSTEM OK - MONITORING ACTIVE");
		m_statusLight = _T("SAFE");
	}

	UpdateData(FALSE);
}

void CDetectionV10Dlg::OnSysCommand(UINT nID, LPARAM lParam)
{
	if ((nID & 0xFFF0) == IDM_ABOUTBOX) {
		CAboutDlg dlgAbout;
		dlgAbout.DoModal();
	}
	else {
		CDialogEx::OnSysCommand(nID, lParam);
	}
}

void CDetectionV10Dlg::OnPaint()
{
	if (IsIconic()) {
		CPaintDC dc(this);
		SendMessage(WM_ICONERASEBKGND, reinterpret_cast<WPARAM>(dc.GetSafeHdc()), 0);
		int cxIcon = GetSystemMetrics(SM_CXICON);
		int cyIcon = GetSystemMetrics(SM_CYICON);
		CRect rect;
		GetClientRect(&rect);
		int x = (rect.Width() - cxIcon + 1) / 2;
		int y = (rect.Height() - cyIcon + 1) / 2;
		dc.DrawIcon(x, y, m_hIcon);
	}
	else {
		CDialogEx::OnPaint();
	}
}

HCURSOR CDetectionV10Dlg::OnQueryDragIcon()
{
	return static_cast<HCURSOR>(m_hIcon);
}
void CDetectionV10Dlg::OnTimer(UINT_PTR nIDEvent)
{
	// Check if this is our specific timer (Timer ID 1)
	if (nIDEvent == 1)
	{
		// This is the polling action
		RunAllDetectionChecks();
	}

	CDialogEx::OnTimer(nIDEvent);
}