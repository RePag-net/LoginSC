/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: TLoginServer.cpp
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
#include "TLoginServer.h"
#include "OLoginServer.h"
//---------------------------------------------------------------------------
DWORD WINAPI thLoginSitzGultig(void* pvParam)
{
	void* pvIterator; void* pvLoschen; COList* vlstLogout = COListV(vmServer, false); COTime zDifferenz;
	while(!((STTHSitzGultig*)pvParam)->bEnde){
		pvIterator = vthlstBenutzer->ThIteratorToBegin_Lock(); pvLoschen = nullptr; zDifferenz.Now(); zDifferenz -= SV_SITZUNGGULTIG;
		while(pvIterator){
			if(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bServer_2 == vLoginServer->bServer_2){
				if(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm == PR_UPDATE_C){
					if(*((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzLetzteAktion < zDifferenz){
						STLogout *vstLogout = (STLogout*)VMBlock(vmServer, sizeof(STLogout));
						MemCopy(vstLogout->bit128Sitzung, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, BY_BIT128);
						vstLogout->ulBenutzer = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ulNummer;
						vstLogout->ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
						vstLogout->vzAnmeldung = COTimeV(vmServer, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
						VMFrei(vmServer, ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.vbSockaddr);
						VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
						VMFreiV(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzLetzteAktion);
						vlstLogout->ToEnd(vstLogout);
						vthlstBenutzer->DeleteElement(pvIterator, pvLoschen, true);
					}
				}
			}
			vthlstBenutzer->NextElement(pvIterator, pvLoschen);
		}
		vthlstBenutzer->ThIteratorEnd();

		pvIterator = vlstLogout->IteratorToBegin();
		while(pvIterator){
			if(vLoginServer->BDoppel){
				STTHServer2Abmeldung* thstServer2Abmeldung = (STTHServer2Abmeldung*)VMBlock(sizeof(STTHServer2Abmeldung));
				MemCopy(thstServer2Abmeldung->bit128Sitzung, ((STLogout*)vlstLogout->Element(pvIterator))->bit128Sitzung, BY_BIT128);
				thstServer2Abmeldung->ulBenutzer = ((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer;
				thstServer2Abmeldung->ucProgramm = PR_UPDATE_C;
				thstServer2Abmeldung->hThread = CreateThread(NULL, 0, thServer2Abmeldung, thstServer2Abmeldung, CREATE_SUSPENDED, NULL);
				SetThreadPriority(thstServer2Abmeldung->hThread, THREAD_PRIORITY_LOWEST);
				ResumeThread(thstServer2Abmeldung->hThread);
			}

			STTHProtokollAbmeldung *thstProtokollAbmeldung = (STTHProtokollAbmeldung*)VMBlock(sizeof(STTHProtokollAbmeldung));
			MemCopy(thstProtokollAbmeldung->bit128Sitzung, ((STLogout*)vlstLogout->Element(pvIterator))->bit128Sitzung, BY_BIT128);
			thstProtokollAbmeldung->ulBenutzer = ((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer;
			thstProtokollAbmeldung->ucProgramm = PR_UPDATE_C;
			thstProtokollAbmeldung->hThread = CreateThread(NULL, 0, thProtokollAbmeldung, thstProtokollAbmeldung, CREATE_SUSPENDED, NULL);
			SetThreadPriority(thstProtokollAbmeldung->hThread, THREAD_PRIORITY_IDLE);
			ResumeThread(thstProtokollAbmeldung->hThread);

			BYTE ucVersuche = 2; COProtokollClient* vRePagClient;
			do{vRePagClient = COProtokollClientV(vmProtokoll, &vLoginServer->stServer, NULL);

				vRePagClient->Schreibe(&((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer, BY_ULONG);
				vRePagClient->SchreibeZeit(((STLogout*)vlstLogout->Element(pvIterator))->vzAnmeldung);

				if(vRePagClient->SendeAufgabe(CS_LOGINSYSTEMABMELDUNG, CS_VINTERN)){
					if(vRePagClient->Senden()){
						if(vRePagClient->Empfangen()) vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE);
					}
				}

				if(vRePagClient->ucInfo){	ucVersuche--;
					if(!ucVersuche && vRePagClient->ucInfo > PF_KEINEVERBINDUNG){ char c11Zahl[11]; COStringA asEintrag("Sitzungsprüfung - Keine Abmeldung durch System Benutzer: ");
						asEintrag += ULONGtoCHAR(c11Zahl, ((STLogout*)vlstLogout->Element(pvIterator))->ulBenutzer); asEintrag += " /Programm: "; 
						asEintrag += ULONGtoCHAR(c11Zahl, PR_UPDATE_C); asEintrag += " /Fehlercode: ";
						asEintrag += ULONGtoCHAR(c11Zahl, vRePagClient->ucInfo); frLogEintrag_Client(vRePagClient, &vLoginServer->stAdminServer, asEintrag.c_Str()); }
				}
				else ucVersuche = 0;
				VMFreiV(vRePagClient);
			}
			while(ucVersuche);

			VMFreiV(((STLogout*)vlstLogout->Element(pvIterator))->vzAnmeldung);
			vlstLogout->DeleteFirstElement(pvIterator, true);
		}
		SuspendThread(((STTHSitzGultig*)pvParam)->hThread);
	}
	VMFreiV(vlstLogout);

	HANDLE hThread = ((STTHSitzGultig*)pvParam)->hThread;
	VMFrei(pvParam);
	CloseHandle(hThread);
	return NULL;
}
//---------------------------------------------------------------------------
DWORD WINAPI thProtokollAnmeldung(void* pvParam)
{
	BYTE ucVersuche = 2; COProtokollClient* vRePagClient; BYTE ucProgramm; ULONG ulBenutzer; bool bAbbruch = false;
	do{ vRePagClient = COProtokollClientV(vmProtokoll, &vLoginServer->stAdminServer, NULL);

			void* pvIterator = vthlstBenutzer->ThIteratorToBegin();
			while(pvIterator){
				if(!BIT128Compare(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, ((STTHProtokollAnmeldung*)pvParam)->bit128Sitzung)){
					vRePagClient->SchreibeZeit(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->vzAnmeldung);
					vRePagClient->Schreibe(&((STBenutzer*)vthlstBenutzer->Element(pvIterator))->bit128Sitzung, BY_BIT128);
					vRePagClient->Schreibe(&((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ulNummer, BY_ULONG);
					vRePagClient->Schreibe(&((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.ulLange, BY_ULONG);
					vRePagClient->Schreibe(((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.vbSockaddr,
						((STBenutzer*)vthlstBenutzer->Element(pvIterator))->stSockAdresse.ulLange);

					vRePagClient->Schreibe(&((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm, BY_BYTE);
					vRePagClient->Schreibe(&((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucRechte, BY_BYTE);

					ulBenutzer = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ulNummer;
					ucProgramm = ((STBenutzer*)vthlstBenutzer->Element(pvIterator))->ucProgramm;
					break;
				}
				vthlstBenutzer->NextElement(pvIterator);
			}
			vthlstBenutzer->ThIteratorEnd();

			if(bAbbruch) ucVersuche = 0;
			else{
				if(vRePagClient->SendeAufgabe(CS_PROTOKOLLANMELDUNG, CS_VINTERN)){
					if(vRePagClient->Senden()){
						if(vRePagClient->Empfangen()) vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE);
					}
				}

				if(vRePagClient->ucInfo){	ucVersuche--;
					if(!ucVersuche && vRePagClient->ucInfo > PF_KEINEVERBINDUNG){ char c11Zahl[11]; COStringA asEintrag("ProtokollAnmeldung - Fehler bei Verbindung Benutzer: ");
						asEintrag += ULONGtoCHAR(c11Zahl, ulBenutzer); asEintrag += " /Programm: "; asEintrag += ULONGtoCHAR(c11Zahl, ucProgramm);
						asEintrag += " /Fehlercode: "; asEintrag += ULONGtoCHAR(c11Zahl, vRePagClient->ucInfo); frLogEintrag_Client(vRePagClient, &vLoginServer->stAdminServer, asEintrag.c_Str());}
				}
				else ucVersuche = 0;
			}
			VMFreiV(vRePagClient);
	}
	while(ucVersuche);

	HANDLE hThread = ((STTHProtokollAnmeldung*)pvParam)->hThread;
	VMFrei(pvParam);
	CloseHandle(hThread);
	return NULL;
}
//---------------------------------------------------------------------------
DWORD WINAPI thProtokollAbmeldung(void* pvParam)
{
	BYTE ucVersuche = 2; COProtokollClient* vRePagClient;
	do{ vRePagClient = COProtokollClientV(vmProtokoll, &vLoginServer->stAdminServer, NULL);

			vRePagClient->Schreibe(&((STTHProtokollAbmeldung*)pvParam)->bit128Sitzung, BY_BIT128);
			if(vRePagClient->SendeAufgabe(CS_PROTOKOLLABMELDUNG, CS_VINTERN)){
				if(vRePagClient->Senden()){
					if(vRePagClient->Empfangen()) vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE);
				}
			}

			if(vRePagClient->ucInfo){	ucVersuche--;
				if(!ucVersuche && vRePagClient->ucInfo > PF_KEINEVERBINDUNG){ char c11Zahl[11]; COStringA asEintrag("ProtokollAbmeldung - Fehler bei Verbindung Benutzer: ");
					asEintrag += ULONGtoCHAR(c11Zahl, ((STTHProtokollAbmeldung*)pvParam)->ulBenutzer); asEintrag += " /Programm: ";
					asEintrag += ULONGtoCHAR(c11Zahl, ((STTHProtokollAbmeldung*)pvParam)->ucProgramm); asEintrag += " /Fehlercode: ";
					asEintrag += ULONGtoCHAR(c11Zahl, vRePagClient->ucInfo); frLogEintrag_Client(vRePagClient, &vLoginServer->stAdminServer, asEintrag.c_Str());}
			}
			else ucVersuche = 0;
			VMFreiV(vRePagClient);
	}
	while(ucVersuche);

	HANDLE hThread = ((STTHProtokollAbmeldung*)pvParam)->hThread;
	VMFrei(pvParam);
	CloseHandle(hThread);
	return NULL;
}
//---------------------------------------------------------------------------
DWORD WINAPI thExterneAbmeldung(void* pvParam)
{
	STServer* pstServer = nullptr;

	switch(((STTHExterneAbmeldung*)pvParam)->ucProgramm){
		case PR_ADMIN_C		: pstServer = &vLoginServer->stAdminServer; break;
		case PR_CLIENT_C	: pstServer = &vLoginServer->vstProgServer[SRV_PROGSERVER]; break;
	}
 
	BYTE ucVersuche = 2; COProtokollClient* vRePagClient;
	do{ vRePagClient = COProtokollClientV(vmProtokoll, pstServer, NULL);

			vRePagClient->Schreibe(&((STTHExterneAbmeldung*)pvParam)->bit128Sitzung, BY_BIT128);

			if(vRePagClient->SendeAufgabe(CS_BENUTZERABMELDUNG, CS_VINTERN)){
				if(vRePagClient->Senden()){
					if(vRePagClient->Empfangen()) vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE);
				}
			}

			if(vRePagClient->ucInfo){	ucVersuche--;
				if(!ucVersuche && vRePagClient->ucInfo > PF_KEINEVERBINDUNG){ char c11Zahl[11]; COStringA asEintrag("ExterneAbmeldung - Fehler bei Verbindung Benutzer: ");
					asEintrag += ULONGtoCHAR(c11Zahl, ((STTHExterneAbmeldung*)pvParam)->ulBenutzer); asEintrag += " /Programm: "; 
					asEintrag += ULONGtoCHAR(c11Zahl, ((STTHExterneAbmeldung*)pvParam)->ucProgramm); asEintrag += " /Fehlercode: ";
					asEintrag += ULONGtoCHAR(c11Zahl, vRePagClient->ucInfo); frLogEintrag_Client(vRePagClient, &vLoginServer->stAdminServer, asEintrag.c_Str()); }
			}
			else ucVersuche = 0;
			VMFreiV(vRePagClient);
	}
	while(ucVersuche);

	HANDLE hThread = ((STTHExterneAbmeldung*)pvParam)->hThread;
	VMFrei(pvParam);
	CloseHandle(hThread);
	return NULL;
}
//---------------------------------------------------------------------------