/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OLoginServer.cpp
For more information see https://github.com/RePag-net/LoginSc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files(the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and /or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions :

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
******************************************************************************/
#include "HLoginSc.h"
#include "OLoginServer.h"
#include "TLoginServer.h"
//-------------------------------------------------------------------------------------------------------------------------------------------
COLoginServer* vLoginServer = nullptr;
BCRYPT_ALG_HANDLE hCryptRandom;
//-------------------------------------------------------------------------------------------------------------------------------------------
COLoginServer* __vectorcall COLoginServerV(_In_ bool bInit, _In_ bool bDoppel, _In_ bool bServer_2, _In_z_ char* c6Ausgleichen, _In_z_ char* c6Optimieren)
{
 vLoginServer = (COLoginServer*)VMBlock(vmServer, sizeof(COLoginServer));
 vLoginServer->COLoginServerV(bInit, bDoppel, bServer_2, c6Ausgleichen, c6Optimieren);
 return vLoginServer;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void CALLBACK Timer_DBCache(void* pvParam, bool bTimerOrWaitFired)
{
	if(vLoginServer){
		if(ResumeThread(vthstDBCacheLoschen->hThread) == -1){
			vthstDBCacheLoschen = (STTHDBCacheLoschen*)VMBlock(vmServer, sizeof(STTHDBCacheLoschen));
			vthstDBCacheLoschen->hThread = CreateThread(NULL, 0, thDBCacheLoschen, vthstDBCacheLoschen, CREATE_SUSPENDED, NULL);
			SetThreadPriority(vthstDBCacheLoschen->hThread, THREAD_PRIORITY_IDLE);
			ResumeThread(vthstDBCacheLoschen->hThread);

			LogEintrag_Server(pBasisServer->asName, "LoginServer DBCacheLoschen ausgefallen - Neustart");
		}
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void CALLBACK Timer_DBSynchron(void* pvParam, bool bTimerOrWaitFired)
{
	TryEnterCriticalSection(&csDBSynchron);
	if(bDBSynchron){ LeaveCriticalSection(&csDBSynchron);
		if(vLoginServer){
			if(ResumeThread(vthstDBSynchron->hThread) == -1){
				vthstDBSynchron = (STTHDBSynchron*)VMBlock(vmServer, sizeof(STTHDBSynchron));
				vthstDBSynchron->hThread = CreateThread(NULL, 0, thDBSynchron, vthstDBSynchron, CREATE_SUSPENDED, NULL);
				SetThreadPriority(vthstDBSynchron->hThread, THREAD_PRIORITY_ABOVE_NORMAL);
				ResumeThread(vthstDBSynchron->hThread);

			  LogEintrag_Server(pBasisServer->asName, "LoginServer DBSynchron ausgefallen - Neustart");
			}
		}
	}
	else LeaveCriticalSection(&csDBSynchron);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void CALLBACK Timer_DBAusgleichen(void* pvParam, bool bTimerOrWaitFired)
{
	COTime* vzZeit = COTimeV(); COStringA* vasZeit = COStringAV(); vzZeit->Now()->StrTime(vasZeit)->ShortRight(3); 
	if(*vasZeit == vLoginServer->c6Ausgleichen) vLoginServer->DBAusgleichen(NULL);
	if(*vasZeit == vLoginServer->c6Optimieren) vLoginServer->DBStartOptimierung(NULL); 
	VMFreiV(vzZeit); VMFreiV(vasZeit);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall frTimerStart(void)
{
	CreateTimerQueueTimer(&vLoginServer->htDBCache, hTimerQueue, (WAITORTIMERCALLBACK)Timer_DBCache, NULL, 10000, 300000, 0);
	CreateTimerQueueTimer(&vLoginServer->htDBSynchron, hTimerQueue, (WAITORTIMERCALLBACK)Timer_DBSynchron, NULL, 10000, DB_SYNCHRONWARTEN, 0);
	CreateTimerQueueTimer(&vLoginServer->htDBAusgleichen, hTimerQueue, (WAITORTIMERCALLBACK)Timer_DBAusgleichen, NULL, 10000, 60000, 0);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void CALLBACK Timer_SitzungGultig(void* pvParam, bool bTimerOrWaitFired)
{
 if(ResumeThread(thstSitzGultig->hThread) == -1){
	 thstSitzGultig = (STTHSitzGultig*)VMBlock(vmServer, sizeof(STTHSitzGultig));
	 thstSitzGultig->hThread = CreateThread(NULL, 0, thLoginSitzGultig, thstSitzGultig, CREATE_SUSPENDED, NULL);
	 SetThreadPriority(thstSitzGultig->hThread, THREAD_PRIORITY_IDLE);
	 ResumeThread(thstSitzGultig->hThread);

	 LogEintrag_Server(pBasisServer->asName, "LoginServer Sitzungskontrolle ausgefallen - Neustart");
 }
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall frAufgabeIntern(COProtokollServer* pRePagServer, USHORT& usAufgabe)
{
	char c2Ungultig[2]; *(PUSHORT)&c2Ungultig = 0; char c46IPBuffer[46]; COStringA asEintrag;
	WSABUF wsaBuffer; wsaBuffer.buf = c2Ungultig; wsaBuffer.len = 2;
	pBasisServer->WSASenden_Overlapped(pRePagServer, wsaBuffer);

	if(!pRePagServer->bIPV6){
		ULONG ulSockaddr = ((sockaddr_in*)pRePagServer->pstSockAdresse->vbSockaddr)->sin_addr.s_addr;
		if(vLoginServer->stServer.stSockaddrIV4_1.vbSockaddr && ((sockaddr_in*)vLoginServer->stServer.stSockaddrIV4_1.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stLoginServer.bit128Core_1, BY_BIT128);
		else if(vLoginServer->stServer.stSockaddrIV4_2.vbSockaddr && ((sockaddr_in*)vLoginServer->stServer.stSockaddrIV4_2.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stLoginServer.bit128Core_2, BY_BIT128);
		else if(vLoginServer->stAdminServer.stSockaddrIV4_1.vbSockaddr && ((sockaddr_in*)vLoginServer->stAdminServer.stSockaddrIV4_1.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stAdminServer.bit128Core_1, BY_BIT128);
		else if(vLoginServer->stAdminServer.stSockaddrIV4_2.vbSockaddr && ((sockaddr_in*)vLoginServer->stAdminServer.stSockaddrIV4_2.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stAdminServer.bit128Core_2, BY_BIT128);
		else if(vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr &&
						((sockaddr_in*)vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->vstProgServer[SRV_PROGSERVER].bit128Core_1, BY_BIT128);
		else if(vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr && 
						((sockaddr_in*)vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr)->sin_addr.s_addr == ulSockaddr)
			MemCopy(pRePagServer->bit128Core_Client, pBasisServer->vstProgServer[SRV_PROGSERVER].bit128Core_2, BY_BIT128);
	}
	else{
	char c46EigeneIPNummer[46]; ZeroMem(c46EigeneIPNummer, 46); char c46EmpfangeneIPNummer[46]; ZeroMem(c46EmpfangeneIPNummer, 46);
	InetNtop(AF_INET6, &((sockaddr_in6*)pRePagServer->pstSockAdresse->vbSockaddr)->sin6_addr, c46EmpfangeneIPNummer, 46);
	if(vLoginServer->stServer.stSockaddrIV6_1.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->stServer.stSockaddrIV6_1.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stLoginServer.bit128Core_1, BY_BIT128);
	else if(vLoginServer->stServer.stSockaddrIV6_2.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->stServer.stSockaddrIV6_2.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stLoginServer.bit128Core_2, BY_BIT128);
	else if(vLoginServer->stAdminServer.stSockaddrIV6_1.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->stAdminServer.stSockaddrIV6_1.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stAdminServer.bit128Core_1, BY_BIT128);
	else if(vLoginServer->stAdminServer.stSockaddrIV6_2.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->stAdminServer.stSockaddrIV6_2.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->stAdminServer.bit128Core_2, BY_BIT128);
	else if(vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->vstProgServer[SRV_PROGSERVER].bit128Core_1, BY_BIT128);
	else if(vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr && !StrCompare(c46EmpfangeneIPNummer, 46,
						inet_ntop(AF_INET6, &((sockaddr_in6*)vLoginServer->vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr)->sin6_addr, c46EigeneIPNummer, 46), 46))
		MemCopy(pRePagServer->bit128Core_Client, pBasisServer->vstProgServer[SRV_PROGSERVER].bit128Core_2, BY_BIT128);
}

	switch(usAufgabe){
		case CS_NEUESITZUNG            : vLoginServer->NeueSitzung(pRePagServer); break;
		case CS_LOGINSYSTEMABMELDUNG   : vLoginServer->LoginSystemAbmeldung(pRePagServer); break;
		case CS_SITZUNGSLISTE          : vLoginServer->Sitzungsliste(pRePagServer); break;
		case CS_SERVER2ANMELDUNG       : vLoginServer->Server2Anmeldung(pRePagServer); break;
		case CS_SERVER2ABMELDUNG       : vLoginServer->Server2Abmeldung(pRePagServer); break;
		case CS_EXTERNSYSTEMABMELDUNG  : vLoginServer->ExternSystemAbmeldung(pRePagServer); break;
		case CS_CLIENTWECHSEL          : vLoginServer->ClientWechsel(pRePagServer); break;
		case CS_SITZUNGEN              : vLoginServer->Sitzungen(pRePagServer); break;
		case CS_VIRTUALMEMORY          : vLoginServer->VirtualMemory(pRePagServer); break;
		case CS_DBTABELLELESEN         : vLoginServer->DBTabelleLesen(pRePagServer); break;
		case CS_DBDATENSATZANDERN      : vLoginServer->DBDatenSatzAndern(pRePagServer); break;
		case CS_DBDATENSATZEINFUGEN    : vLoginServer->DBDatenSatzEinfugen(pRePagServer); break;
		case CS_DBDATENSATZMAXEINFUGEN : vLoginServer->DBDatenSatzMaxEinfugen(pRePagServer); break;
		case CS_DBDATENSATZLOSCHEN     : vLoginServer->DBDatenSatzLoschen(pRePagServer); break;
		case CS_DBSYNCHRON             : vLoginServer->DBSynchron(pRePagServer); break;
		case CS_DBSTARTOPTIMIERUNG     : vLoginServer->DBStartOptimierung(pRePagServer); break;
		case CS_DBAUSGLEICHEN          : vLoginServer->DBAusgleichen(pRePagServer); break;
		case CS_DBENCRYPTINITAL				 : vLoginServer->DBEncryptInital(pRePagServer); break;
		case CS_CORECONNECT						 : vLoginServer->CoreConnect(pRePagServer); break;

		default : asEintrag = "Unbekannte interne Aufgabe von "; ZeroMem(c46IPBuffer, 46);
							if(!pRePagServer->bIPV6) asEintrag += inet_ntop(AF_INET, &((sockaddr_in*)pRePagServer->pstSockAdresse->vbSockaddr)->sin_addr, c46IPBuffer, 16);
							else asEintrag += inet_ntop(AF_INET6, &((sockaddr_in6*)pRePagServer->pstSockAdresse->vbSockaddr)->sin6_addr, c46IPBuffer, 46);
							LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
	}

	if(pRePagServer->ucInfo > SF_KEINESITZUNG){
		char c11Zahl[11]; asEintrag = "Fehler in Interner-Funktion: "; asEintrag += ULONGtoCHAR(c11Zahl, usAufgabe);
		asEintrag += " /Fehlercode: "; asEintrag += ULONGtoCHAR(c11Zahl, pRePagServer->ucInfo); LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
		pRePagServer->ucInfo = SF_UNBEKANNTEAUFGABE;
		pRePagServer->Senden(); 
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall frAufgabeExtern(COProtokollServer* pRePagServer, USHORT& usAufgabe, USHORT& usVersion)
{
	char c46IPBuffer[46]; COStringA asEintrag;

	switch(usAufgabe){
			case CS_UPDATE                     : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->Update(pRePagServer); break;
			case CS_PROGVERSION                : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->ProgVersion(pRePagServer); break;
			case CS_ADMINNEWS                  : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->AdminNews(pRePagServer); break;
			case CS_LOGINLOGOUT                : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->LoginLogout(pRePagServer); break;
			case CS_BENUTZERVORGABE            : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->BenutzerVorgabe(pRePagServer); break;
			case CS_SUCHBENUTZER               : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->SuchBenutzer(pRePagServer); break;
			case CS_BENUTZERDATEN              : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->BenutzerDaten(pRePagServer); break;
			case CS_BENUTZERANDERN             : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_SONDER_1))
																							vLoginServer->BenutzerAndern(pRePagServer); break;
			case CS_NEUESPASSWORT							 : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->NeuesPasswort(pRePagServer); break;
			 
			case CS_DBTABELLELESEN             : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->DBTabelleLesen(pRePagServer); break;
			case CS_DBDATENSATZANDERN          : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_ANDERN))
																							vLoginServer->DBDatenSatzAndern(pRePagServer); break;
			case CS_DBDATENSATZEINFUGEN        : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_EINFUGEN))
																							vLoginServer->DBDatenSatzEinfugen(pRePagServer); break;
			case CS_DBDATENSATZMAXEINFUGEN     : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_EINFUGEN))
																							vLoginServer->DBDatenSatzMaxEinfugen(pRePagServer); break;
			case CS_DBDATENSATZLOSCHEN         : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LOSCHEN))
																							vLoginServer->DBDatenSatzLoschen(pRePagServer); break;
			case CS_BENUTZERANMELDUNG          : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->BenutzerAnmeldung(pRePagServer); break;
			case CS_BENUTZERABMELDUNG          : if(vLoginServer->RechteKontrolle(pRePagServer, ZR_LESEN))
																							vLoginServer->BenutzerAbmeldung(pRePagServer); break;

			default : asEintrag = "Unbekannte externe Aufgabe von "; ZeroMem(c46IPBuffer, 46);
								if(!pRePagServer->bIPV6) asEintrag += inet_ntop(AF_INET, &((sockaddr_in*)pRePagServer->pstSockAdresse->vbSockaddr)->sin_addr, c46IPBuffer, 16);
								else asEintrag += inet_ntop(AF_INET6, &((sockaddr_in6*)pRePagServer->pstSockAdresse->vbSockaddr)->sin6_addr, c46IPBuffer, 46);
								LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
	}

	if(pRePagServer->ucInfo > SF_KEINESITZUNG){
		char c11Zahl[11]; asEintrag = "Fehler in Externer-Funktion: "; asEintrag += ULONGtoCHAR(c11Zahl, usAufgabe);
		asEintrag += ULONGtoCHAR(c11Zahl, usVersion); asEintrag += " /Fehlercode: "; asEintrag += ULONGtoCHAR(c11Zahl, pRePagServer->ucInfo);
		LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
		pRePagServer->ucInfo = SF_UNBEKANNTEAUFGABE;
		pRePagServer->Senden();
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::COLoginServerV(_In_ bool bInit, _In_ bool bDoppelA, _In_ bool bServer_2A, _In_z_ char* c6AusgleichenA, _In_z_ char* c6OptimierenA)
{
	//Sleep(20000);

	BDoppel = bDoppelA; bServer_2 = bServer_2A;
	MemCopy(c6Ausgleichen, c6AusgleichenA, 6); MemCopy(c6Optimieren, c6OptimierenA, 6);

	HKEY hSchlussel = NULL; char pcDatabasePath[MAX_PATH]; DWORD dwBytes = MAX_PATH;
	if(!RegOpenKeyEx(HKEY_LOCAL_MACHINE, pcServiceSchlussel, 0, KEY_ALL_ACCESS, &hSchlussel)){
		if(!RegQueryValueEx(hSchlussel, "DatabasePath", 0, 0, (PBYTE)pcDatabasePath, &dwBytes)){
			MemCopy(&pcDatabasePath[dwBytes - 1], "\\", 2);
		}
		else return false;
	}
	else return false;

	HRSRC hResource = NULL;
	if(!(hResource = FindResource(NULL, MAKEINTRESOURCE(IDR_DBBENUTZER), RT_RCDATA))) return false;
	COBasisServerV(hResource, pcDatabasePath);

	pfnAufgabeIntern = frAufgabeIntern; pfnAufgabeExtern = frAufgabeExtern; pfnTimerStart = frTimerStart;

	DWORD lpMinimumWorkingSetSize, lpMaximumWorkingSetSize;
	HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, false, GetCurrentProcessId());
	lpMinimumWorkingSetSize = 12288000; lpMaximumWorkingSetSize = 17408000;
	SetProcessWorkingSetSize(hProcess, lpMinimumWorkingSetSize, lpMaximumWorkingSetSize);

	asName = "Login_"; char c11Zahl[11]; asName += ULONGtoCHAR(c11Zahl, (bServer_2 + 1));

	WSADATA wsaData; addrinfo* addrResult = nullptr; //char c46IPBuffer[46];
	addrinfo addrVorgabe = { 0 };
	addrVorgabe.ai_socktype = SOCK_STREAM;
	addrVorgabe.ai_protocol = IPPROTO_TCP;

	char c256HostName[256];
	if(WSAStartup(MAKEWORD(2, 2), &wsaData) == NULL) gethostname(c256HostName, 256);
	else return false;

	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(DNS_QUORRA, PORT_CORE_STR, &addrVorgabe, &addrResult)){
		stCoreServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
		stCoreServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stCoreServer.stSockaddrIV4_1.ulLange);
		MemCopy(stCoreServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stCoreServer.stSockaddrIV4_1.ulLange);
		stCoreServer.stSockaddrIV4_2.vbSockaddr = nullptr; stCoreServer.stSockaddrIV4_2.ulLange = NULL;
		
		(((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_QUORRA, stCoreServer.bit128Core_1));
		freeaddrinfo(addrResult);
	}
	else{	stCoreServer.stSockaddrIV4_1.vbSockaddr = nullptr; stCoreServer.stSockaddrIV4_1.ulLange = NULL;	}
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
	if(!getaddrinfo(DNS_QUORRA, PORT_CORE_STR, &addrVorgabe, &addrResult)){
		stCoreServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
		stCoreServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stCoreServer.stSockaddrIV6_1.ulLange);
		MemCopy(stCoreServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stCoreServer.stSockaddrIV6_1.ulLange);
		stServer.stSockaddrIV6_2.vbSockaddr = nullptr; stServer.stSockaddrIV6_2.ulLange = NULL;
		if(!stCoreServer.stSockaddrIV4_1.vbSockaddr) (((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_QUORRA, stCoreServer.bit128Core_1));
		freeaddrinfo(addrResult);
	}
	else{ stCoreServer.stSockaddrIV6_1.vbSockaddr = nullptr; stCoreServer.stSockaddrIV6_1.ulLange = NULL; }
; addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(c256HostName, PORT_CORE_STR, &addrVorgabe, &addrResult)){
		stCoreServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
		stCoreServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stCoreServer.stSockaddrIV4_2.ulLange);
		MemCopy(stCoreServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stCoreServer.stSockaddrIV4_2.ulLange);
		
		((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stCoreServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{ stCoreServer.stSockaddrIV4_2.vbSockaddr = nullptr; stCoreServer.stSockaddrIV4_2.ulLange = NULL; }
		addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
	if(!getaddrinfo(c256HostName, PORT_CORE_STR, &addrVorgabe, &addrResult)){
		stCoreServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
		stCoreServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stCoreServer.stSockaddrIV6_2.ulLange);
		MemCopy(stCoreServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stCoreServer.stSockaddrIV6_2.ulLange);
		
		if(!stCoreServer.stSockaddrIV4_2.vbSockaddr) ((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stCoreServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{ stCoreServer.stSockaddrIV6_2.vbSockaddr = nullptr; stCoreServer.stSockaddrIV6_2.ulLange = NULL; }
	addrResult = nullptr;

	stCoreServer.asIPClient = asName;
	InitializeCriticalSection(&stCoreServer.csServer);
	stCoreServer.usPort = PORT_CORE;
	stCoreServer.av16AES_CryptKeys = nullptr;
	stCoreServer.bServer_2 = false;

	if(!bServer_2){
		addrVorgabe.ai_family = AF_INET;
		if(!getaddrinfo(c256HostName, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
			stServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
			stServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV4_1.ulLange);
			MemCopy(stServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV4_1.ulLange);
			stServer.stSockaddrIV4_2.vbSockaddr = nullptr; stServer.stSockaddrIV4_2.ulLange = NULL;

			stLoginServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
			stLoginServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV4_1.ulLange);
			MemCopy(stLoginServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV4_1.ulLange);
			stLoginServer.stSockaddrIV4_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_2.ulLange = NULL;
		
			((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stServer.bit128Core_1);
			MemCopy(stLoginServer.bit128Core_1, stServer.bit128Core_1, BY_BIT128);
			freeaddrinfo(addrResult);
		}
		else{ stServer.stSockaddrIV4_1.vbSockaddr = nullptr; stServer.stSockaddrIV4_1.ulLange = NULL;
					stLoginServer.stSockaddrIV4_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_1.ulLange = NULL;	}
		addrResult = nullptr;

		addrVorgabe.ai_family = AF_INET6;
		if(!getaddrinfo(c256HostName, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
			stServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
			stServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV6_1.ulLange);
			MemCopy(stServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV6_1.ulLange);
			stServer.stSockaddrIV6_2.vbSockaddr = nullptr; stServer.stSockaddrIV6_2.ulLange = NULL;

			stLoginServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
			stLoginServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV6_1.ulLange);
			MemCopy(stLoginServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV6_1.ulLange);
			stLoginServer.stSockaddrIV6_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_2.ulLange = NULL;

			if(!stServer.stSockaddrIV4_1.vbSockaddr){ ((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stServer.bit128Core_1);
				MemCopy(stLoginServer.bit128Core_1, stServer.bit128Core_1, BY_BIT128); }
			freeaddrinfo(addrResult);
		}
		else{ stServer.stSockaddrIV6_1.vbSockaddr = nullptr; stServer.stSockaddrIV6_1.ulLange = NULL;
					stLoginServer.stSockaddrIV6_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_1.ulLange = NULL;	}
		addrResult = nullptr;

		if(BDoppel){
			addrVorgabe.ai_family = AF_INET;
			if(!getaddrinfo(DNS_LOGINSERVER_2, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
				stServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
				stServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV4_2.ulLange);
				MemCopy(stServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV4_2.ulLange);

				stLoginServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
				stLoginServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV4_2.ulLange);
				MemCopy(stLoginServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV4_2.ulLange);
			
				(((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_LOGINSERVER_2, stLoginServer.bit128Core_2));
				MemCopy(stServer.bit128Core_2, stLoginServer.bit128Core_2, BY_BIT128);
				freeaddrinfo(addrResult);
			}
			else{	stServer.stSockaddrIV4_2.vbSockaddr = nullptr; stServer.stSockaddrIV4_2.ulLange = NULL;
						stLoginServer.stSockaddrIV4_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_2.ulLange = NULL;	}
			addrResult = nullptr;

			addrVorgabe.ai_family = AF_INET6;
			if(!getaddrinfo(DNS_LOGINSERVER_2, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
				stServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
				stServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV6_2.ulLange);
				MemCopy(stServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV6_2.ulLange);

				stLoginServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
				stLoginServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV6_2.ulLange);
				MemCopy(stLoginServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV6_2.ulLange);
				
				if(!stServer.stSockaddrIV4_2.vbSockaddr){ (((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_LOGINSERVER_2, stLoginServer.bit128Core_2));
					MemCopy(stServer.bit128Core_2, stLoginServer.bit128Core_2, BY_BIT128); }
				freeaddrinfo(addrResult);
			}
			else{ stServer.stSockaddrIV6_2.vbSockaddr = nullptr; stServer.stSockaddrIV6_2.ulLange = NULL;
						stLoginServer.stSockaddrIV6_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_2.ulLange = NULL;	}
			addrResult = nullptr;
		}
	}
	else{
		addrVorgabe.ai_family = AF_INET;
		if(!getaddrinfo(c256HostName, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
			stServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
			stServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV4_2.ulLange);
			MemCopy(stServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV4_2.ulLange);
			stServer.stSockaddrIV4_1.vbSockaddr = nullptr; stServer.stSockaddrIV4_1.ulLange = NULL;

			stLoginServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
			stLoginServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV4_2.ulLange);
			MemCopy(stLoginServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV4_2.ulLange);
			stLoginServer.stSockaddrIV4_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_1.ulLange = NULL;

			((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stServer.bit128Core_2);
			MemCopy(stLoginServer.bit128Core_2, stServer.bit128Core_2, BY_BIT128);
			freeaddrinfo(addrResult);
		}
		else{	stServer.stSockaddrIV4_2.vbSockaddr = nullptr; stServer.stSockaddrIV4_2.ulLange = NULL;
					stLoginServer.stSockaddrIV4_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_2.ulLange = NULL; }
	  addrResult = nullptr;

		addrVorgabe.ai_family = AF_INET6;
		if(!getaddrinfo(c256HostName, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
			stServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
			stServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV6_2.ulLange);
			MemCopy(stServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV6_2.ulLange);
			stServer.stSockaddrIV6_1.vbSockaddr = nullptr; stServer.stSockaddrIV6_1.ulLange = NULL;

			stLoginServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
			stLoginServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV6_2.ulLange);
			MemCopy(stLoginServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV6_2.ulLange);
			stLoginServer.stSockaddrIV6_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_1.ulLange = NULL;

			if(!stServer.stSockaddrIV4_2.vbSockaddr){ ((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](stServer.bit128Core_2);
				MemCopy(stLoginServer.bit128Core_2, stServer.bit128Core_2, BY_BIT128); }
			freeaddrinfo(addrResult);
		}
		else{ stServer.stSockaddrIV6_2.vbSockaddr = nullptr; stServer.stSockaddrIV6_2.ulLange = NULL;
					stLoginServer.stSockaddrIV6_2.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_2.ulLange = NULL;	}
		addrResult = nullptr;

		if(BDoppel){
			addrVorgabe.ai_family = AF_INET;
			if(!getaddrinfo(DNS_LOGINSERVER_1, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
				stServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
				stServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV4_1.ulLange);
				MemCopy(stServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV4_1.ulLange);

				stLoginServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
				stLoginServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV4_1.ulLange);
				MemCopy(stLoginServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV4_1.ulLange);

				(((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_LOGINSERVER_1, stLoginServer.bit128Core_1));
				MemCopy(stServer.bit128Core_1, stLoginServer.bit128Core_1, BY_BIT128);
				freeaddrinfo(addrResult);
			}
			else{	stServer.stSockaddrIV4_1.vbSockaddr = nullptr; stServer.stSockaddrIV4_1.ulLange = NULL;
						stLoginServer.stSockaddrIV4_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV4_1.ulLange = NULL;	}
			addrResult = nullptr;

			addrVorgabe.ai_family = AF_INET6;
			if(!getaddrinfo(DNS_LOGINSERVER_1, PORT_LOGIN_STR, &addrVorgabe, &addrResult)){
				stServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
				stServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stServer.stSockaddrIV6_1.ulLange);
				MemCopy(stServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stServer.stSockaddrIV6_1.ulLange);
				
				stLoginServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
				stLoginServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stLoginServer.stSockaddrIV6_1.ulLange);
				MemCopy(stLoginServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stLoginServer.stSockaddrIV6_1.ulLange);

				if(!stServer.stSockaddrIV4_1.vbSockaddr){ (((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_LOGINSERVER_1, stLoginServer.bit128Core_1));
					MemCopy(stServer.bit128Core_1, stLoginServer.bit128Core_1, BY_BIT128); }
				freeaddrinfo(addrResult);
			}
			else{ stServer.stSockaddrIV6_1.vbSockaddr = nullptr; stServer.stSockaddrIV6_1.ulLange = NULL;
						stLoginServer.stSockaddrIV6_1.vbSockaddr = nullptr; stLoginServer.stSockaddrIV6_1.ulLange = NULL;	}
			addrResult = nullptr;
		}
	}
	stServer.asIPClient = asName;
	InitializeCriticalSection(&stServer.csServer);
	stServer.usPort = PORT_LOGIN;
	stServer.bServer_2 = false;
	stServer.av16AES_CryptKeys = nullptr;

	stLoginServer.asIPClient = asName;
	InitializeCriticalSection(&stLoginServer.csServer);
	stLoginServer.usPort = PORT_LOGIN;
	stLoginServer.bServer_2 = false;
	stLoginServer.av16AES_CryptKeys = nullptr;

	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(DNS_ADMINSERVER_1, PORT_ADMIN_STR, &addrVorgabe, &addrResult)){
		stAdminServer.stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
		stAdminServer.stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, stAdminServer.stSockaddrIV4_1.ulLange);
		MemCopy(stAdminServer.stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, stAdminServer.stSockaddrIV4_1.ulLange);
		stAdminServer.stSockaddrIV4_2.vbSockaddr = nullptr; stAdminServer.stSockaddrIV4_2 .ulLange = NULL;

		((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_ADMINSERVER_1, stAdminServer.bit128Core_1);
		freeaddrinfo(addrResult);
	}
	else{ stAdminServer.stSockaddrIV4_1.vbSockaddr = nullptr; stAdminServer.stSockaddrIV4_1.ulLange = NULL; }
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
	if(!getaddrinfo(DNS_ADMINSERVER_1, PORT_ADMIN_STR, &addrVorgabe, &addrResult)){
		stAdminServer.stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
		stAdminServer.stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, stAdminServer.stSockaddrIV6_1.ulLange);
		MemCopy(stAdminServer.stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, stAdminServer.stSockaddrIV6_1.ulLange);
		stAdminServer.stSockaddrIV6_2.vbSockaddr = nullptr; stAdminServer.stSockaddrIV6_2.ulLange = NULL;
		
		if(!stAdminServer.stSockaddrIV4_1.vbSockaddr) ((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_ADMINSERVER_1, stAdminServer.bit128Core_1);
		freeaddrinfo(addrResult);
	}
	else{ stAdminServer.stSockaddrIV6_1.vbSockaddr = nullptr; stAdminServer.stSockaddrIV6_1.ulLange = NULL; }
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(DNS_ADMINSERVER_2, PORT_ADMIN_STR, &addrVorgabe, &addrResult)){
		stAdminServer.stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
		stAdminServer.stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, stAdminServer.stSockaddrIV4_2.ulLange);
		MemCopy(stAdminServer.stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, stAdminServer.stSockaddrIV4_2.ulLange);

		((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_ADMINSERVER_2, stAdminServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{	stAdminServer.stSockaddrIV4_2.vbSockaddr = nullptr; stAdminServer.stSockaddrIV4_2.ulLange = NULL;	}
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
	if(!getaddrinfo(DNS_ADMINSERVER_2, PORT_ADMIN_STR, &addrVorgabe, &addrResult)){
		stAdminServer.stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
		stAdminServer.stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, stAdminServer.stSockaddrIV6_2.ulLange);
		MemCopy(stAdminServer.stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, stAdminServer.stSockaddrIV6_2.ulLange);

		if(!stAdminServer.stSockaddrIV4_2.vbSockaddr) ((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_ADMINSERVER_2, stAdminServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{	stAdminServer.stSockaddrIV6_2.vbSockaddr = nullptr; stAdminServer.stSockaddrIV6_2.ulLange = NULL;	}
	addrResult = nullptr;

	vstProgServer = (STServer*)VMBlock(vmServer, sizeof(STServer) + 1);
	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(DNS_SERVER_1, PORT_SERVER_STR, &addrVorgabe, &addrResult)){
		vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.ulLange = (ULONG)addrResult->ai_addrlen;
		vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr = VMBlock(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.ulLange);
		MemCopy(vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr, addrResult->ai_addr, vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.ulLange);
		vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.ulLange = NULL;

		(((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_SERVER_1, vstProgServer[SRV_PROGSERVER].bit128Core_1));
		freeaddrinfo(addrResult);
	}
	else{	vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.ulLange = NULL; }
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
  if(!getaddrinfo(DNS_SERVER_1, PORT_SERVER_STR, &addrVorgabe, &addrResult)){
		vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.ulLange = (ULONG)addrResult->ai_addrlen;
		vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr = VMBlock(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.ulLange);
		MemCopy(vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr, addrResult->ai_addr, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.ulLange);
		vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.ulLange = NULL;
		
		if(!vstProgServer[SRV_PROGSERVER].stSockaddrIV4_1.vbSockaddr) (((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_SERVER_1, vstProgServer[SRV_PROGSERVER].bit128Core_1));
		freeaddrinfo(addrResult);
	}
	else{	vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.ulLange = NULL;	}
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET;
	if(!getaddrinfo(DNS_SERVER_2, PORT_SERVER_STR, &addrVorgabe, &addrResult)){
		vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.ulLange = (ULONG)addrResult->ai_addrlen;
		vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr = VMBlock(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.ulLange);
		MemCopy(vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr, addrResult->ai_addr, vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.ulLange);
		
		((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_SERVER_2, stAdminServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{	vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.ulLange = NULL;	}
	addrResult = nullptr;

	addrVorgabe.ai_family = AF_INET6;
	if(!getaddrinfo(DNS_SERVER_2, PORT_SERVER_STR, &addrVorgabe, &addrResult)){
		vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.ulLange = (ULONG)addrResult->ai_addrlen;
		vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr = VMBlock(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.ulLange);
		MemCopy(vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr, addrResult->ai_addr, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.ulLange);

		if(!vstProgServer[SRV_PROGSERVER].stSockaddrIV4_2.vbSockaddr) ((FnDNSToCore*)vbProgInternA)[FN_DNSTOCORE](DNS_SERVER_2, stAdminServer.bit128Core_2);
		freeaddrinfo(addrResult);
	}
	else{	vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr = nullptr; vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.ulLange = NULL;	}
	addrResult = nullptr;

	stAdminServer.asIPClient = asName;
	InitializeCriticalSection(&stAdminServer.csServer);
	stAdminServer.usPort = PORT_ADMIN;
	stAdminServer.bServer_2 = false;
	stAdminServer.av16AES_CryptKeys = nullptr;

	vstProgServer[SRV_PROGSERVER].asIPClient = asName;
	InitializeCriticalSection(&vstProgServer[SRV_PROGSERVER].csServer);
	vstProgServer[SRV_PROGSERVER].usPort = PORT_SERVER;
	vstProgServer[SRV_PROGSERVER].bServer_2 = false;
	vstProgServer[SRV_PROGSERVER].av16AES_CryptKeys = nullptr;

	STTHDBStart* thstDBStart;
	thstDBStart = (STTHDBStart*)VMBlock(sizeof(STTHDBStart));
	thstDBStart->bInit = bInit;
	thstDBStart->hThread = CreateThread(NULL, 0, thDBStart, thstDBStart, CREATE_SUSPENDED, NULL);
	SetThreadPriority(thstDBStart->hThread, THREAD_PRIORITY_NORMAL);
	ResumeThread(thstDBStart->hThread);

	thstSitzGultig = (STTHSitzGultig*)VMBlock(vmServer, sizeof(STTHSitzGultig));
	thstSitzGultig->bEnde = false;
	thstSitzGultig->hThread = CreateThread(NULL, 0, thLoginSitzGultig, thstSitzGultig, CREATE_SUSPENDED, NULL);
	SetThreadPriority(thstSitzGultig->hThread, THREAD_PRIORITY_IDLE);

	CreateTimerQueueTimer(&htSitzungGultig, hTimerQueue, (WAITORTIMERCALLBACK)Timer_SitzungGultig, NULL, 1000, 30000, 0);

	BCryptOpenAlgorithmProvider(&hCryptRandom, BCRYPT_RNG_ALGORITHM, NULL, 0);

	SetEvent(phthDBTabellen[ucTabAnzahl]);


	return true;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
VMEMORY __vectorcall COLoginServer::COFreiV(void)
{
 //LogEintrag_Server(pBasisServer->asName, "Der Server wurde beendet");

 thstSitzGultig->bEnde = true; ResumeThread(thstSitzGultig->hThread);
 CloseHandle(thstSitzGultig->hThread); VMFrei(vmServer, thstSitzGultig);

 DeleteCriticalSection(&stCoreServer.csServer); VMFrei(vmServer, stCoreServer.stSockaddrIV6_1.vbSockaddr);
 DeleteCriticalSection(&stServer.csServer); DeleteCriticalSection(&stAdminServer.csServer);
 DeleteCriticalSection(&stLoginServer.csServer); DeleteCriticalSection(&vstProgServer[SRV_PROGSERVER].csServer);

 VMFrei(vmServer, stServer.stSockaddrIV6_1.vbSockaddr); VMFrei(vmServer, stLoginServer.stSockaddrIV6_1.vbSockaddr);
 VMFrei(vmServer, stServer.stSockaddrIV6_2.vbSockaddr); VMFrei(vmServer, stLoginServer.stSockaddrIV6_2.vbSockaddr);

 VMFrei(vmServer, stAdminServer.stSockaddrIV6_1.vbSockaddr); VMFrei(vmServer, stAdminServer.stSockaddrIV6_2.vbSockaddr);
 VMFrei(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_1.vbSockaddr); VMFrei(vmServer, vstProgServer[SRV_PROGSERVER].stSockaddrIV6_2.vbSockaddr);
 VMFrei(vmServer, vstProgServer);

 BCryptCloseAlgorithmProvider(hCryptRandom, NULL);

 return ((COBasisServer*)this)->COFreiV();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::DBTabelleLesen(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ BYTE ucTabelle;

		pRePagServer->Lese(&ucTabelle, BY_BYTE);

		switch(ucTabelle){
			case TAB_BENUTZER     : pRePagServer->NeueSendung(); TabBenutzer(pRePagServer); break;
			case TAB_ANMELDUNG    : pRePagServer->NeueSendung(); TabAnmeldung(pRePagServer); break;
			case TAB_PASSWORT			: pRePagServer->NeueSendung(); TabPasswort(pRePagServer); break;
			case TAB_BERECHTIGUNG : pRePagServer->NeueSendung(); TabBerechtigung(pRePagServer); break;
			case TAB_GRUPPEN      : pRePagServer->NeueSendung(); TabGruppen(pRePagServer); break;
			case TAB_LOGINLOGOUT  : TabLoginLogout(pRePagServer); break;
			case TAB_FALSCHPASS   : pRePagServer->NeueSendung(); TabFalschPass(pRePagServer); break;
			case TAB_NEWS         : pRePagServer->NeueSendung(); TabNews(pRePagServer); break;
			case TAB_NEWSTEXTE    : pRePagServer->NeueSendung(); TabNewsTexte(pRePagServer); break;
			case TAB_PROGRAMME    : pRePagServer->NeueSendung(); TabProgramme(pRePagServer); break;
			case TAB_UPDATES      : pRePagServer->NeueSendung(); TabUpdates(pRePagServer); break;
		}
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::NeueSitzung(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){
		if(pRePagServer->ucInfo) goto Ende;

		ULONG ulBenutzer; bool bGesperrt; BYTE ucProgramm, ucRechte; ULONG ulBytes = pRePagServer->ulBytes;
		COStringA asBenutzer, asProgVersion;

		pRePagServer->LeseStringA(&asBenutzer, FT_SHORTSTR);
		pRePagServer->Lese(&ucProgramm, BY_BYTE);
		pRePagServer->LeseStringA(&asProgVersion, FT_SHORTSTR);

		pRePagServer->NeueSendung();

		if(pRePagServer->ucInfo) goto Ende;
     
		ZeroMem(c16SuperAdmin, 16);
		MemCopy(c16SuperAdmin, "test", 5); // lass dir etwas eigenes einfallen

		//if(asBenutzer != c16SuperAdmin){
		if(asBenutzer != "test"){
			if(Benutzer_NeueSitzung(pRePagServer, &asBenutzer, ulBenutzer, bGesperrt)){
				if(!bGesperrt){
					if(Programme_NeueSitzung(pRePagServer, &asProgVersion, ucProgramm)){
						if(Berechtigung_NeueSitzung(pRePagServer, ulBenutzer, ucProgramm, ucRechte)){
							BIT128 bit128Sitzung; bool bGefunden = true; COTime zLogin;
							do{
								//while(!uiSitzung) rand_s(&uiSitzung);
								if(Is_RNGenerator()){
									while(!_rdrand32_step(&((UINT*)bit128Sitzung)[0]));
									while(!_rdrand32_step(&((UINT*)bit128Sitzung)[1]));
									while(!_rdrand32_step(&((UINT*)bit128Sitzung)[2]));
									while(!_rdrand32_step(&((UINT*)bit128Sitzung)[3]));
								}
								else BCryptGenRandom(hCryptRandom, bit128Sitzung, 16, 0);

								void* pvIterator = vthlstBenutzer->ThIteratorToBegin();
								while(pvIterator){
									if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, bit128Sitzung)){ bGefunden = false; break; }
									vthlstBenutzer->NextElement(pvIterator);
								}
								vthlstBenutzer->ThIteratorEnd();
							} while(!bGefunden);

							STBenutzer* vstBenutzer = (STBenutzer*)VMBlock(vmServer, sizeof(STBenutzer));
							vstBenutzer->vzLetzteAktion = COTimeV(vmServer)->Now();
							vstBenutzer->vzAnmeldung = COTimeV(vmServer)->Now();
							vstBenutzer->ulNummer = ulBenutzer;
							MemCopy(vstBenutzer->bit128Sitzung, bit128Sitzung, BY_BIT128);
							vstBenutzer->ucProgramm = ucProgramm;
							vstBenutzer->ucRechte = ucRechte;
							vstBenutzer->stSockAdresse.ulLange = pRePagServer->pstSockAdresse->ulLange;
							vstBenutzer->stSockAdresse.vbSockaddr = VMBlock(vmServer, vstBenutzer->stSockAdresse.ulLange);
							MemCopy(vstBenutzer->stSockAdresse.vbSockaddr, pRePagServer->pstSockAdresse->vbSockaddr, vstBenutzer->stSockAdresse.ulLange);

							vthlstBenutzer->ThToEnd(vstBenutzer);

							char c24Kennung[24], cKennung = 0, cDatum = 0; char c8Zeit[8];
							zLogin.Read(c8Zeit);
							for(char c = 0; c < 24; c++){
 								if(c == 1 || c == 3 || c == 5 || c == 7 || c == 9 || c == 11 || c == 13 || c == 15){ c24Kennung[c] = c8Zeit[cDatum]; cDatum++; }
								else{ c24Kennung[c] = bit128Sitzung[cKennung]; cKennung++; }
  							}

							unsigned int uiZufall = 0; while(!uiZufall) rand_s(&uiZufall);

							pRePagServer->ucInfo = 0;
							pRePagServer->Schreibe(c24Kennung, 24);
							pRePagServer->Schreibe(&uiZufall, BY_UINT);
						}
						else{
							pRePagServer->ucInfo = 3; char c11Zahl[11]; COStringA asEintrag("Keine Programmberechtigung: Benutzer: ");
							asEintrag += asBenutzer + " /Programm: " + ULONGtoCHAR(c11Zahl, ucProgramm); LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
						}
					}
					else{
						char c11Zahl[11]; COStringA asEintrag("Ungültige Programmversion: Benutzer: "); asEintrag += asBenutzer + " /Programm: " +
						ULONGtoCHAR(c11Zahl, ucProgramm) + " ProgVersion: " + asProgVersion;
						LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
						pRePagServer->ucInfo = 4;
					}
				}
				else pRePagServer->ucInfo = 2;
			}
			else{ 
				pRePagServer->ucInfo = 1;	COStringA asEintrag("Unbekannter Benutzeranmeldung: ");	asEintrag += asBenutzer; LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
			}
		}
		else{ 
			BIT128 bit128Sitzung; bool bGefunden = true; COTime zLogin;
			do{
				if(Is_RNGenerator()){
					while(!_rdrand32_step(&((UINT*)bit128Sitzung)[0]));
					while(!_rdrand32_step(&((UINT*)bit128Sitzung)[1]));
					while(!_rdrand32_step(&((UINT*)bit128Sitzung)[2]));
					while(!_rdrand32_step(&((UINT*)bit128Sitzung)[3]));
				}
				else BCryptGenRandom(hCryptRandom, bit128Sitzung, 16, 0);

				void* pvIterator = vthlstBenutzer->ThIteratorToBegin();
				while(pvIterator){
					if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, bit128Sitzung)){ bGefunden = false; break; }
					vthlstBenutzer->NextElement(pvIterator);
				}
				vthlstBenutzer->ThIteratorEnd();
			}
			while(!bGefunden);

			STBenutzer *vstBenutzer = (STBenutzer*)VMBlock(vmServer, sizeof(STBenutzer));
			vstBenutzer->vzLetzteAktion = COTimeV(vmServer)->Now();
			vstBenutzer->vzAnmeldung = COTimeV(vmServer)->Now();
			vstBenutzer->ulNummer = 1;
			MemCopy(vstBenutzer->bit128Sitzung, bit128Sitzung, BY_BIT128);
			vstBenutzer->ucProgramm = ucProgramm;
			vstBenutzer->ucRechte = 255;
			vstBenutzer->stSockAdresse.ulLange = pRePagServer->pstSockAdresse->ulLange;
			vstBenutzer->stSockAdresse.vbSockaddr = VMBlock(vmServer, vstBenutzer->stSockAdresse.ulLange);
			MemCopy(vstBenutzer->stSockAdresse.vbSockaddr, pRePagServer->pstSockAdresse->vbSockaddr, vstBenutzer->stSockAdresse.ulLange);

			vthlstBenutzer->ThToEnd(vstBenutzer);

			char c24Kennung[24], cKennung = 0, cDatum = 0; char c8Zeit[8];
			zLogin.Read(c8Zeit);
			for(char c = 0; c < 24; c++){
				if(c == 1 || c == 3 || c == 5 || c == 7 || c == 9 || c == 11 || c == 13 || c == 15){ c24Kennung[c] = c8Zeit[cDatum]; cDatum++; }
				else{ c24Kennung[c] = bit128Sitzung[cKennung]; cKennung++; }
			}

			unsigned int uiZufall = 0; while(!uiZufall) rand_s(&uiZufall);

			pRePagServer->ucInfo = 0;
			pRePagServer->Schreibe(c24Kennung, 24);
			pRePagServer->Schreibe(&uiZufall, BY_UINT);
		}
	}
Ende:
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerAnmeldung(COProtokollServer* pRePagServer)
{
 if(pRePagServer->Empfangen()){
		COStringA asPasswort, asCompuName, asinternIPNummer, asDBPasswort;
		bool bDBPassFalsch, bDBgesperrt;

		pRePagServer->LeseStringA(&asPasswort, FT_SHORTSTR);
		pRePagServer->LeseStringA(&asCompuName, FT_SHORTSTR);
		pRePagServer->LeseStringA(&asinternIPNummer, FT_SHORTSTR);

		pRePagServer->NeueSendung();

		if(Benutzer_Anmeldung(pRePagServer, &asDBPasswort, bDBPassFalsch, bDBgesperrt)){
			if(asDBPasswort == asPasswort){
				if(bDBPassFalsch) PassFalschZuruck(pRePagServer);
				COTime* vzAnmeldung = COTimeV(); BYTE ucProgramm; bool bAnmeldung = true;
				try{ void* pvIterator = vthlstBenutzer->ThIteratorToBegin_Lock(); void* pvLoschen = nullptr;
					while(pvIterator){
						if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, pRePagServer->bit128Sitzung)){
							ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
							if(ucProgramm != PR_UPDATE_C){
								if(ExterneBenutzerAnmeldung(pRePagServer, (STBenutzer*)vthlstBenutzer->Element(pvIterator))){
									vthlstBenutzer->DeleteElement(pvIterator, pvLoschen, true); bAnmeldung = false; break;}
							}

							((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bServer_2 = bServer_2;
							*vzAnmeldung = *((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung;
							break;
						}
						vthlstBenutzer->NextElement(pvIterator, pvLoschen);
					}  
					vthlstBenutzer->ThIteratorEnd();
				}
				catch(...){ pRePagServer->ucInfo = 114; vthlstBenutzer->ThIteratorEnd(); throw pRePagServer->ucInfo;}

				if(bAnmeldung){
					if(ucProgramm != PR_ADMIN_C){
						STTHProtokollAnmeldung* thstProtokollAnmeldung = (STTHProtokollAnmeldung*)VMBlock(sizeof(STTHProtokollAnmeldung));
						MemCopy(thstProtokollAnmeldung->bit128Sitzung, pRePagServer->bit128Sitzung, BY_BIT128);
						thstProtokollAnmeldung->hThread = CreateThread(NULL, 0, thProtokollAnmeldung, thstProtokollAnmeldung, CREATE_SUSPENDED, NULL);
						SetThreadPriority(thstProtokollAnmeldung->hThread, THREAD_PRIORITY_HIGHEST);
						ResumeThread(thstProtokollAnmeldung->hThread);
					}

					if(BDoppel){
						STTHServer2Anmeldung* thstServer2Anmeldung = (STTHServer2Anmeldung*)VMBlock(sizeof(STTHServer2Anmeldung));
						MemCopy(thstServer2Anmeldung->bit128Sitzung, pRePagServer->bit128Sitzung, BY_BIT128);
						thstServer2Anmeldung->hThread = CreateThread(NULL, 0, thServer2Anmeldung, thstServer2Anmeldung, CREATE_SUSPENDED, NULL);
						SetThreadPriority(thstServer2Anmeldung->hThread, THREAD_PRIORITY_ABOVE_NORMAL);
						ResumeThread(thstServer2Anmeldung->hThread);
					}

					Login_Anmeldung(pRePagServer, vzAnmeldung, ucProgramm, &asCompuName, &asinternIPNummer);

					BYTE uc8Zufall[8];
					if(Is_RNGenerator()){
						while(!_rdrand32_step(&((UINT*)uc8Zufall)[0]));
						while(!_rdrand32_step(&((UINT*)uc8Zufall)[1]));
					}
					else BCryptGenRandom(hCryptRandom, (PUCHAR)uc8Zufall, 8, 0);
					pRePagServer->Schreibe(&uc8Zufall, 8);
				}
				VMFreiV(vzAnmeldung);
			}
			else{ BYTE ucProgramm;
					try{ void* pvIterator = vthlstBenutzer->ThIteratorToBegin_Lock(); void* pvLoschen = nullptr;
						while(pvIterator){
								if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, pRePagServer->bit128Sitzung)){
										ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
										char c11Zahl[11]; COStringA asEintrag("Anmeldung-Benutzer: ");
										asEintrag += ULONGtoCHAR(c11Zahl, pRePagServer->ulBenutzer); asEintrag += " /Programm: ";
										asEintrag += ULONGtoCHAR(c11Zahl, ucProgramm); asEintrag += " - Falsches Passwort: '";
										asEintrag += asPasswort + "'"; LogEintrag_Server(pBasisServer->asName, asEintrag.c_Str());
										VMFrei(vmServer, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.vbSockaddr);
										VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
										VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzLetzteAktion);
										vthlstBenutzer->DeleteElement(pvIterator, pvLoschen, true);
										break;
								}
								vthlstBenutzer->NextElement(pvIterator, pvLoschen);
						} 
						vthlstBenutzer->ThIteratorEnd();
					}
					catch(...){ pRePagServer->ucInfo = 115; vthlstBenutzer->ThIteratorEnd(); throw pRePagServer->ucInfo; }
					PassFalsch(pRePagServer, &asPasswort, ucProgramm, &asCompuName);
			}
		}
		else{
			if(!bDBgesperrt) pRePagServer->ucInfo = 3;
			else pRePagServer->ucInfo = 4;
		}
 }
 pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
BYTE __vectorcall COLoginServer::ExterneBenutzerAnmeldung(COProtokollServer* pRePagServer, STBenutzer* vstBenutzer)
{
	STServer* pstServer = nullptr;

	switch(vstBenutzer->ucProgramm){
		case PR_ADMIN_C   : pstServer = &stAdminServer;	break;
		case PR_CLIENT_C	: pstServer = &vstProgServer[SRV_PROGSERVER]; break;
	}

	BYTE ucVersuche = 2; COProtokollClient* vRePagClient;
	do{ vRePagClient = COProtokollClientV(vmProtokoll, pstServer, 0);

			vRePagClient->SchreibeZeit(vstBenutzer->vzAnmeldung);
			vRePagClient->Schreibe(&vstBenutzer->bit128Sitzung, BY_BIT128);
			vRePagClient->Schreibe(&vstBenutzer->stSockAdresse.ulLange, BY_ULONG);
			vRePagClient->Schreibe(vstBenutzer->stSockAdresse.vbSockaddr, vstBenutzer->stSockAdresse.ulLange);
			vRePagClient->Schreibe(&vstBenutzer->ulNummer, BY_ULONG);
			vRePagClient->Schreibe(&vstBenutzer->ucProgramm, BY_BYTE);
			vRePagClient->Schreibe(&vstBenutzer->ucRechte, BY_BYTE);

			if(vRePagClient->SendeAufgabe(CS_BENUTZERANMELDUNG, CS_VINTERN)){
				if(vRePagClient->Senden()){ 
					if(vRePagClient->Empfangen()){
						if(!vRePagClient->ucInfo){ vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE); 
							if(!vRePagClient->ucInfo){
								if(stServer.bServer_2){ COStringA asEintrag("LoginServer_ExterneBenutzerAnmeldung - SERVER_2 Anmeldung Benutzer: "); char c11Zahl[11];
									asEintrag += ULONGtoCHAR(c11Zahl, vstBenutzer->ulNummer); asEintrag += " /Programm: ";
									asEintrag += ULONGtoCHAR(c11Zahl, vstBenutzer->ucProgramm); frLogEintrag_Client(vRePagClient, &stAdminServer, asEintrag.c_Str());
								}
							}
						}
					}
				}
			}

			if(vRePagClient->ucInfo){
				if(!--ucVersuche){ char c11Zahl[11]; COStringA asEintrag("ExterneBenutzerAnmeldung - Keine Verbindung Externe Anmeldung Benutzer: ");
					asEintrag += ULONGtoCHAR(c11Zahl, vstBenutzer->ulNummer); asEintrag += " /Programm: "; asEintrag += ULONGtoCHAR(c11Zahl, vstBenutzer->ucProgramm);
					frLogEintrag_Client(vRePagClient, &stAdminServer, asEintrag.c_Str()); }
				VMFreiV(vRePagClient);
			}
			else{ ucVersuche = 0;	VMFreiV(vRePagClient); }
	}
	while(ucVersuche);

	return vRePagClient->ucInfo;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerAbmeldung(COProtokollServer* pRePagServer)
{
	BYTE ucProgramm; COTime zAnmeldung; bool bGefunden = false;

  void* pvIterator = vthlstBenutzer->ThIteratorToBegin_Lock(); void* pvLoschen = nullptr;
	while(pvIterator){
		if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, pRePagServer->bit128Sitzung)){
			ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
			zAnmeldung = *((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung;
				
			VMFrei(vmServer, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.vbSockaddr);
			VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
			VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzLetzteAktion);

			bGefunden = true;
			pRePagServer->SendeOK();
			pRePagServer->Senden();

			vthlstBenutzer->DeleteElement(pvIterator, pvLoschen, true);
			break;
		}
		vthlstBenutzer->NextElement(pvIterator, pvLoschen);
	}
	vthlstBenutzer->ThIteratorEnd();

	if(!pvIterator || !bGefunden){ pRePagServer->ucInfo = 1; pRePagServer->Senden(); }
		
	if(ucProgramm != PR_UPDATE_C){
		STTHExterneAbmeldung *thstExterneAbmeldung = (STTHExterneAbmeldung*)VMBlock(sizeof(STTHExterneAbmeldung));
		MemCopy(thstExterneAbmeldung->bit128Sitzung, pRePagServer->bit128Sitzung, BY_BIT128);
		thstExterneAbmeldung->ulBenutzer = pRePagServer->ulBenutzer;
		thstExterneAbmeldung->ucProgramm = ucProgramm;
		thstExterneAbmeldung->hThread = CreateThread(NULL, 0, thExterneAbmeldung, thstExterneAbmeldung, CREATE_SUSPENDED, NULL);
		SetThreadPriority(thstExterneAbmeldung->hThread, THREAD_PRIORITY_LOWEST);
		ResumeThread(thstExterneAbmeldung->hThread);
	}

	if(ucProgramm != PR_ADMIN_C){
		STTHProtokollAbmeldung *thstProtokollAbmeldung = (STTHProtokollAbmeldung*)VMBlock(sizeof(STTHProtokollAbmeldung));
		MemCopy(thstProtokollAbmeldung->bit128Sitzung, pRePagServer->bit128Sitzung, BY_BIT128);
		thstProtokollAbmeldung->ulBenutzer = pRePagServer->ulBenutzer;
		thstProtokollAbmeldung->ucProgramm = ucProgramm;
		thstProtokollAbmeldung->hThread = CreateThread(NULL, 0, thProtokollAbmeldung, thstProtokollAbmeldung, CREATE_SUSPENDED, NULL);
		SetThreadPriority(thstProtokollAbmeldung->hThread, THREAD_PRIORITY_IDLE);
		ResumeThread(thstProtokollAbmeldung->hThread);
	}

	Benutzer_Abmeldung(pRePagServer, pRePagServer->ulBenutzer, &zAnmeldung, 0);

	if(BDoppel){
		STTHServer2Abmeldung* thstServer2Abmeldung = (STTHServer2Abmeldung*)VMBlock(sizeof(STTHServer2Abmeldung));
		MemCopy(thstServer2Abmeldung->bit128Sitzung, pRePagServer->bit128Sitzung, BY_BIT128);
		thstServer2Abmeldung->ulBenutzer = pRePagServer->ulBenutzer;
		thstServer2Abmeldung->ucProgramm = ucProgramm;
		thstServer2Abmeldung->hThread = CreateThread(NULL, 0, thServer2Abmeldung, thstServer2Abmeldung, CREATE_SUSPENDED, NULL);
		SetThreadPriority(thstServer2Abmeldung->hThread, THREAD_PRIORITY_LOWEST);
		ResumeThread(thstServer2Abmeldung->hThread);
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::ExternSystemAbmeldung(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ COList* vlstLogout = COListV(false); void* pvIterator; void* pvLoschen;
	BIT128 bit128Sitzung; ULONG ulBytes = pRePagServer->ulBytes / 4;
		for(ULONG ulx = 0; ulx < ulBytes; ulx++){ 
			pRePagServer->Lese(&bit128Sitzung, BY_BIT128);
			pvIterator = vthlstBenutzer->ThIteratorToBegin_Lock(); pvLoschen = nullptr;
			while(pvIterator){
				if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, bit128Sitzung)){
						STLogout *vstLogout = (STLogout*)VMBlock(sizeof(STLogout));
						MemCopy(vstLogout->bit128Sitzung, bit128Sitzung, BY_BIT128);
						vstLogout->ulBenutzer = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ulNummer;
						vstLogout->ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
						vstLogout->vzAnmeldung = COTimeV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
						vlstLogout->ToEnd(vstLogout);
						VMFrei(vmServer, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.vbSockaddr);
						VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
						VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzLetzteAktion);
						vthlstBenutzer->DeleteElement(pvIterator, pvLoschen, true);
						break;
				}
				vthlstBenutzer->NextElement(pvIterator, pvLoschen);
			}
			vthlstBenutzer->ThIteratorEnd();
		}

		pvIterator = vlstLogout->IteratorToBegin();
		while(pvIterator){
			if(BDoppel){
				STTHServer2Abmeldung* thstServer2Abmeldung = (STTHServer2Abmeldung*)VMBlock(sizeof(STTHServer2Abmeldung));
				MemCopy(thstServer2Abmeldung->bit128Sitzung, ((STLogout*)vlstLogout->Element(pvIterator))->bit128Sitzung, BY_BIT128);
				thstServer2Abmeldung->ulBenutzer = ((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer;
				thstServer2Abmeldung->ucProgramm = ((STLogout*)vlstLogout->Element(pvIterator))->ucProgramm;
				thstServer2Abmeldung->hThread = CreateThread(NULL, 0, thServer2Abmeldung, thstServer2Abmeldung, CREATE_SUSPENDED, NULL);
				SetThreadPriority(thstServer2Abmeldung->hThread, THREAD_PRIORITY_LOWEST);
				ResumeThread(thstServer2Abmeldung->hThread);
			}

			if(((STLogout*)vlstLogout->Element(pvIterator))->ucProgramm != PR_ADMIN_C){
				STTHProtokollAbmeldung *thstProtokollAbmeldung = (STTHProtokollAbmeldung*)VMBlock(sizeof(STTHProtokollAbmeldung));
				MemCopy(thstProtokollAbmeldung->bit128Sitzung, bit128Sitzung, BY_BIT128);
				thstProtokollAbmeldung->ulBenutzer = pRePagServer->ulBenutzer;
				thstProtokollAbmeldung->ucProgramm = ((STLogout*)vlstLogout->Element(pvIterator))->ucProgramm;
				thstProtokollAbmeldung->hThread = CreateThread(NULL, 0, thProtokollAbmeldung, thstProtokollAbmeldung, CREATE_SUSPENDED, NULL);
				SetThreadPriority(thstProtokollAbmeldung->hThread, THREAD_PRIORITY_IDLE);
				ResumeThread(thstProtokollAbmeldung->hThread);
			}

			Benutzer_Abmeldung(pRePagServer, ((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer,
																			((STLogout*)vlstLogout->Element(pvIterator))->vzAnmeldung, 1);

			VMFreiV(((STLogout*)vlstLogout->Element(pvIterator))->vzAnmeldung);
			vlstLogout->DeleteFirstElement(pvIterator, true);
		}
		VMFreiV(vlstLogout);

		pRePagServer->SendeOK();
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::LoginSystemAbmeldung(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ ULONG ulBenutzer; COTime* vzAnmeldung = COTimeV();

		pRePagServer->Lese(&ulBenutzer, BY_ULONG);
		pRePagServer->LeseZeit(vzAnmeldung);

		Benutzer_Abmeldung(pRePagServer, ulBenutzer, vzAnmeldung, 1);
		
		pRePagServer->SendeOK();
		VMFreiV(vzAnmeldung);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::AdminNews(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()) AdminNews_Loschen(pRePagServer);
	pRePagServer->NeueSendung();
	AdminNews_Lesen(pRePagServer);
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::Update(COProtokollServer* pRePagServer)
{
  if(pRePagServer->Empfangen()){
	  COStringA* vasProgName = COStringAV(); COStringA* vasProgVersion = COStringAV();
		pRePagServer->LeseStringA(vasProgName, FT_SHORTSTR);
		pRePagServer->LeseStringA(vasProgVersion, FT_SHORTSTR);

		pRePagServer->NeueSendung();

		COList* vlProgramm = Update_Dateien(pRePagServer, vasProgName, vasProgVersion);
		if(vlProgramm->Number()){
			COList* vlasDateien = COListV(false); COList* vlasDatTemp = COListV(false);
			void* pvIteratorDatTemp; void* pvIteratorDateien; ULONG ulx; bool bGefunden = false;
			void* pvProgramm = vlProgramm->IteratorToBegin();
			StringAtoList(vlasDateien, *(COStringA*)vlProgramm->Element(pvProgramm));
			VMFreiV((COStringA*)vlProgramm->Element(pvProgramm));
			vlProgramm->DeleteFirstElement(pvProgramm, false);
			while(pvProgramm){
					StringAtoList(vlasDatTemp, *(COStringA*)vlProgramm->Element(pvProgramm));
					pvIteratorDatTemp = vlasDatTemp->IteratorToBegin();
					while(pvIteratorDatTemp){
						pvIteratorDateien = vlasDateien->IteratorToBegin(); ulx = 0;
						while(pvIteratorDateien){
								if(*((COStringA*)vlasDateien->Element(pvIteratorDateien)) != *((COStringA*)vlasDatTemp->Element(pvIteratorDatTemp))){
									if(ulx == vlasDateien->Number() - 1){ vlasDateien->ToEnd(vlasDatTemp->Element(pvIteratorDatTemp)); bGefunden = true;}
									else ulx++;
									vlasDateien->NextElement(pvIteratorDateien);
								}
								else break;
						}
						if(!bGefunden) VMFreiV((COStringA*)vlasDatTemp->Element(pvIteratorDatTemp));
						vlasDatTemp->NextElement(pvIteratorDatTemp);
					}
					vlasDatTemp->DeleteList(false);
					VMFreiV((COStringA*)vlProgramm->Element(pvProgramm));
					vlProgramm->DeleteFirstElement(pvProgramm, false);
			}

			void* pvIterator = vlasDatTemp->IteratorToBegin();
			while(pvIterator){ VMFreiV((COStringA*)vlasDatTemp->Element(pvIterator)); vlasDatTemp->DeleteFirstElement(pvIterator, false);}
			VMFreiV(vlasDatTemp);
			pvIterator = vlProgramm->IteratorToBegin();
			while(pvIterator){ VMFreiV((COStringA*)vlProgramm->Element(pvIterator)); vlProgramm->DeleteFirstElement(pvIterator, false);}
			VMFreiV(vlProgramm);

			ULONG ulTemp = vlasDateien->Number();
			pRePagServer->Schreibe(&ulTemp, BY_ULONG);

			pvIteratorDateien = vlasDateien->IteratorToBegin();
			while(pvIteratorDateien){
				pRePagServer->SchreibeStringA((COStringA*)vlasDateien->Element(pvIteratorDateien), FT_SHORTSTR);
				VMFreiV((COStringA*)vlasDateien->Element(pvIteratorDateien));
				vlasDateien->DeleteFirstElement(pvIteratorDateien, false);
			}
			VMFreiV(vlasDateien);

			Update_Programm(pRePagServer, vasProgName);
		}
		else pRePagServer->ucInfo = 1;

	 VMFreiV(vasProgName); VMFreiV(vasProgVersion);
  }
  pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::ProgVersion(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){
		COList lsProgramme(false);

		while(pRePagServer->ulBytes){
			COStringA* vasProgName = COStringAV();
			pRePagServer->LeseStringA(vasProgName, FT_SHORTSTR);
			lsProgramme.ToEnd(vasProgName);
		}

		pRePagServer->NeueSendung();

		ProgVersion(pRePagServer, &lsProgramme);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::SuchBenutzer(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ BYTE ucSpalte; COStringA* vasDBParam = COStringAV();

		pRePagServer->Lese(&ucSpalte, BY_BYTE);
		pRePagServer->LeseStringA(vasDBParam, FT_SHORTSTR);
		pRePagServer->NeueSendung();

		SuchBenutzer(pRePagServer, ucSpalte, vasDBParam);
		VMFreiV(vasDBParam);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerDaten(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ ULONG ulNummer;
		pRePagServer->Lese(&ulNummer, BY_ULONG);
		pRePagServer->NeueSendung();
		BenutzerDaten(pRePagServer, ulNummer);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerAndern(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){ ULONG ulNummer;
		pRePagServer->Lese(&ulNummer, BY_ULONG);
		if(ulNummer) BenutzerAndern(pRePagServer, ulNummer);
		else BenutzerNeu(pRePagServer);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::NeuesPasswort(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){
	  PasswortNeu(pRePagServer);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------