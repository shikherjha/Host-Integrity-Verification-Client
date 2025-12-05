
// DetectionV1.0Dlg.h : header file
//

#pragma once


// CDetectionV10Dlg dialog
class CDetectionV10Dlg : public CDialogEx
{
// Construction
public:
	CDetectionV10Dlg(CWnd* pParent = nullptr);	// standard constructor

// Dialog Data
#ifdef AFX_DESIGN_TIME
	enum { IDD = IDD_DETECTIONV10_DIALOG };
#endif

	protected:
	virtual void DoDataExchange(CDataExchange* pDX);	// DDX/DDV support


// Implementation
protected:
	HICON m_hIcon;

	// Generated message map functions
	virtual BOOL OnInitDialog();
	afx_msg void OnSysCommand(UINT nID, LPARAM lParam);
	afx_msg void OnPaint();
	afx_msg HCURSOR OnQueryDragIcon();
	afx_msg void OnTimer(UINT_PTR nIDEvent); // For constant polling
	DECLARE_MESSAGE_MAP()
public:
	// Variable for the List Control (Detailed Status)
	CListCtrl m_reportList;

	// Helper functions for logic
	void RunAllDetectionChecks();
	void AddReportLine(CString checkName, int score, CString severity, CString details);
	CString m_statusMessage;
	CString m_statusLight;
	CEdit m_lastCheckTime;
};
