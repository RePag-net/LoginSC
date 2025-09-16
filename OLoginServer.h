/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OLoginServer.h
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
#pragma once
//-------------------------------------------------------------------------------------------------------------------------------------------
typedef struct STPassFalsch{
  unsigned char ulBenutzer;
	COTime* vzDatum;
} STPassFalsch;
//-------------------------------------------------------------------------------------------------------------------------------------------
class COLoginServer : public COBasisServer
{
  friend void __vectorcall frTimerStart(void);
  friend void CALLBACK Timer_DBAusgleichen(void* pvParam, bool bTimerOrWaitFired);
	friend void __vectorcall frAufgabeExtern(COProtokollServer* pRePagServer, USHORT& usAufgabe, USHORT& usVersion);
	friend void __vectorcall frAufgabeIntern(COProtokollServer* pRePagServer, USHORT& usAufgabe);

private: 
	char c16SuperAdmin[16];
	void __vectorcall Update(COProtokollServer* pRePagServer);
	void __vectorcall ProgVersion(COProtokollServer* pRePagServer);
	void __vectorcall NeueSitzung(COProtokollServer* pRePagServer);
	void __vectorcall BenutzerAnmeldung(COProtokollServer* pRePagServer);
	void __vectorcall BenutzerAbmeldung(COProtokollServer* pRePagServer);
	BYTE __vectorcall ExterneBenutzerAnmeldung(COProtokollServer* pRePagServer, STBenutzer* vstBenutzer);
	void __vectorcall ExternSystemAbmeldung(COProtokollServer* pRePagServer);
	void __vectorcall AdminNews(COProtokollServer* pRePagServer);
	void __vectorcall LoginSystemAbmeldung(COProtokollServer* pRePagServer);
	void __vectorcall LoginLogout(COProtokollServer* pRePagServer);
	void __vectorcall DBTabelleLesen(COProtokollServer* pRePagServer);
  void __vectorcall SuchBenutzer(COProtokollServer* pRePagServer);
  void __vectorcall BenutzerVorgabe(COProtokollServer* pRePagServer);
  void __vectorcall BenutzerDaten(COProtokollServer* pRePagServer);
  void __vectorcall BenutzerAndern(COProtokollServer* pRePagServer);
  void __vectorcall NeuesPasswort(COProtokollServer* pRePagServer);

  bool __vectorcall SuchProgramm(COProtokollServer* pRePagServer, unsigned char& ucProgramm, COStringA* pasProgName);
  bool __vectorcall SuchUpdates(COProtokollServer* pRePagServer, COStringA* pasProgName, COStringA* pasVersion);
  void __vectorcall SuchBenutzer_Nachname(COProtokollServer* pRePagServer, unsigned long ulNummer);
  void __vectorcall SuchBenutzer_Nummer(COProtokollServer* pRePagServer, unsigned long ulNummer);
  void __vectorcall BenutzerDaten_Programm(COProtokollServer* pRePagServer, unsigned char& ucNummer);
  void __vectorcall BenutzerAndern_FelderLoschen(COProtokollServer* pRePagServer, STDSAndern* pstDSAndern, short& sRecht_Andern, STDSLoschen* pstDSLoschen, short& sRecht_Loschen,
                                                 STDSEinfugen* pstDSEinfugen, short& sRecht_Einfugen, STDSAndern& stDSAndern_Anmeldung, STDSAndern& stDSAndern_Benutzer, STDSAndern& stDSAndern_Passwort);

  void __vectorcall TabBenutzer(COProtokollServer* pRePagServer);
  void __vectorcall TabAnmeldung(COProtokollServer* pRePagServer);
  void __vectorcall TabPasswort(COProtokollServer* pRePagServer);
  void __vectorcall TabBerechtigung(COProtokollServer* pRePagServer);
  void __vectorcall TabGruppen(COProtokollServer* pRePagServer);
  void __vectorcall TabLoginLogout(COProtokollServer* pRePagServer);
  void __vectorcall TabFalschPass(COProtokollServer* pRePagServer);
  void __vectorcall TabNews(COProtokollServer* pRePagServer);
  void __vectorcall TabNewsTexte(COProtokollServer* pRePagServer);
  void __vectorcall TabProgramme(COProtokollServer* pRePagServer);
  void __vectorcall TabUpdates(COProtokollServer* pRePagServer);
  bool __vectorcall Benutzer_NeueSitzung(COProtokollServer* pRePagServer, COStringA* pasBenutzername, unsigned long& ulBenutzer, bool& bGesperrt);
  bool __vectorcall Programme_NeueSitzung(COProtokollServer* pRePagServer, COStringA* pasProgVersion, unsigned char& ucProgramm);
  bool __vectorcall Berechtigung_NeueSitzung(COProtokollServer* pRePagServer, unsigned long& ulBenutzer, unsigned char& ucProgramm, unsigned char& ucRechte);
  bool __vectorcall Benutzer_Anmeldung(COProtokollServer* pRePagServer, COStringA* pasPasswort, bool& bPassFalsch, bool& bgesperrt);
  void __vectorcall PassFalschZuruck(COProtokollServer* pRePagServer);
  void __vectorcall Login_Anmeldung(COProtokollServer* pRePagServer, COTime* pzDatum, unsigned char& ucProgramm, COStringA* pasCompuName, COStringA* pasinternIPNummer);
  void __vectorcall PassFalsch(COProtokollServer* pRePagServer, COStringA* pasPasswort, BYTE& ucProgramm, COStringA* pasCompuName);
  void __vectorcall Benutzer_Abmeldung(COProtokollServer* pRePagServer, unsigned long& ulBenutzer, COTime* pzLogin, unsigned char ucSystem);
  void __vectorcall AdminNews_Loschen(COProtokollServer* pRePagServer);
  void __vectorcall AdminNews_Lesen(COProtokollServer* pRePagServer);
  void __vectorcall ProgVersion(COProtokollServer* pRePagServer, COList* plProgramme);
  COList* __vectorcall Update_Dateien(COProtokollServer* pRePagServer, COStringA* pasProgName, COStringA* pasVersion);
  void __vectorcall Update_Programm(COProtokollServer* pRePagServer, COStringA* pasProgName);
  void __vectorcall SuchBenutzer(COProtokollServer* pRePagServer, unsigned char& ucSuchSpalte, COStringA* vasDBParam);
  void __vectorcall BenutzerDaten(COProtokollServer* pRePagServer, unsigned long& ulNummer);
  void __vectorcall BenutzerAndern(COProtokollServer* pRePagServer, unsigned long& ulNummer);
  void __vectorcall BenutzerNeu(COProtokollServer* pRePagServer);
  void __vectorcall PasswortNeu(COProtokollServer* pRePagServer);

protected:

public:
	bool __vectorcall COLoginServerV(_In_ bool bInit, _In_ bool bDoppelA, _In_ bool bServer_2A, _In_z_ char* c6AusgleichenA, _In_z_ char* c6OptimierenA);
	VMEMORY __vectorcall COFreiV(void);
  STSchlussel_Daten stTokenKey_Init;

};
//-------------------------------------------------------------------------------------------------------------------------------------------
COLoginServer* __vectorcall COLoginServerV(_In_ bool bInit, _In_ bool bDoppel, _In_ bool bServer_2, _In_z_ char* c6Ausgleichen, _In_z_ char* c6Optimieren);
extern COLoginServer* vLoginServer;
//-------------------------------------------------------------------------------------------------------------------------------------------