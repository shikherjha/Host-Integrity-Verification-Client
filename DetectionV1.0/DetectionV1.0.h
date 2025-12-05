
// DetectionV1.0.h : main header file for the PROJECT_NAME application
//

#pragma once

#ifndef __AFXWIN_H__
	#error "include 'pch.h' before including this file for PCH"
#endif

#include "resource.h"		// main symbols


// CDetectionV10App:
// See DetectionV1.0.cpp for the implementation of this class
//

class CDetectionV10App : public CWinApp
{
public:
	CDetectionV10App();

// Overrides
public:
	virtual BOOL InitInstance();

// Implementation

	DECLARE_MESSAGE_MAP()
};

extern CDetectionV10App theApp;
