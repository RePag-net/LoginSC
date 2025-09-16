/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OLoginBank.h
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
void __vectorcall COLoginServer::TabBenutzer(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_BENUTZER; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_BENUTZER); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_BENUTZER), TabSpaltenAnzahl(TAB_BENUTZER));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
	while(pvDatenSatz){
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSANREDE, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSTITEL, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KBBILD, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_UCGRUPPE, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_MSMEMO, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_BERLOSCHEN, pRePagServer);
		NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
	}
	DatenSatzEnde(TAB_BENUTZER);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabBenutzer", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabAnmeldung(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_ANMELDUNG; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_ANMELDUNG); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_ANMELDUNG), TabSpaltenAnzahl(TAB_ANMELDUNG));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
	while(pvDatenSatz){
		FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
		FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
		FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_BFALSCHPASS, pRePagServer);
		FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_BGESPERRT, pRePagServer);
		NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
	}
	DatenSatzEnde(TAB_ANMELDUNG);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabAnmeldung", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabPasswort(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_PASSWORT; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_PASSWORT); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_PASSWORT), TabSpaltenAnzahl(TAB_PASSWORT));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_PASSWORT);
	while(pvDatenSatz){
		FeldWert(TAB_PASSWORT, pvDatenSatz, SPL_PASSWORT_ULBENUTZER, pRePagServer);
		FeldWert(TAB_PASSWORT, pvDatenSatz, SPL_PASSWORT_KSPASSWORT, pRePagServer);
		NachsterDatenSatz(TAB_PASSWORT, pvDatenSatz);
	}
	DatenSatzEnde(TAB_PASSWORT);

	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabPasswort", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabBerechtigung(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_BERECHTIGUNG; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_BERECHTIGUNG); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_BERECHTIGUNG), TabSpaltenAnzahl(TAB_BERECHTIGUNG));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_BERECHTIGUNG);
	while(pvDatenSatz){
		FeldWert(TAB_BERECHTIGUNG, pvDatenSatz, SPL_BERECHTIGUNG_ULBENUTZER, pRePagServer);
		FeldWert(TAB_BERECHTIGUNG, pvDatenSatz, SPL_BERECHTIGUNG_UCPROGRAMM, pRePagServer);
		FeldWert(TAB_BERECHTIGUNG, pvDatenSatz, SPL_BERECHTIGUNG_UCRECHTE, pRePagServer);
		NachsterDatenSatz(TAB_BERECHTIGUNG, pvDatenSatz);
	}
	DatenSatzEnde(TAB_BERECHTIGUNG);

	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabBerechtigung", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabGruppen(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_GRUPPEN; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_GRUPPEN); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_GRUPPEN), TabSpaltenAnzahl(TAB_GRUPPEN));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_GRUPPEN);
	while(pvDatenSatz){
		FeldWert(TAB_GRUPPEN, pvDatenSatz, SPL_GRUPPEN_UCNUMMER, pRePagServer);
		FeldWert(TAB_GRUPPEN, pvDatenSatz, SPL_GRUPPEN_KSNAME, pRePagServer);
		NachsterDatenSatz(TAB_GRUPPEN, pvDatenSatz);
	}
	DatenSatzEnde(TAB_GRUPPEN);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabGruppen", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabLoginLogout(COProtokollServer* pRePagServer)
{
	BYTE ucSpalte; COStringA* vasDBParam = COStringAV();
	pRePagServer->Lese(&ucSpalte, BY_BYTE);
	pRePagServer->LeseStringA(vasDBParam, FT_SHORTSTR);
	pRePagServer->NeueSendung();

	BYTE ucTemp = TAB_LOGINLOGOUT; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_LOGINLOGOUT); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_LOGINLOGOUT), TabSpaltenAnzahl(TAB_LOGINLOGOUT));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	ucTemp = (BYTE)pRePagServer->ulBytes;

	if(TabSuchen(TAB_LOGINLOGOUT, ucSpalte, vasDBParam, pRePagServer)) FehlerEintrag(pBasisServer->asName, "Fehler bei TabLoginLogout", pRePagServer->ucInfo);
	else if(ucTemp == pRePagServer->ulBytes) pRePagServer->ucInfo = DB_KEINEDATEN;
	VMFreiV(vasDBParam);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabFalschPass(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_FALSCHPASS; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_FALSCHPASS); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_FALSCHPASS), TabSpaltenAnzahl(TAB_FALSCHPASS));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_FALSCHPASS);
	while(pvDatenSatz){
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_ULBENUTZER, pRePagServer);
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_ZDATUM, pRePagServer);
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_KSPASSWORT, pRePagServer);
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_UCPROGRAMM, pRePagServer);
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_KSCOMPUTER, pRePagServer);
		FeldWert(TAB_FALSCHPASS, pvDatenSatz, SPL_FALSCHPASS_KSIPNUMMER, pRePagServer);
		NachsterDatenSatz(TAB_FALSCHPASS, pvDatenSatz);
	}
	DatenSatzEnde(TAB_FALSCHPASS);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabFalschPass", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabNews(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_NEWS; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_NEWS); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_NEWS), TabSpaltenAnzahl(TAB_NEWS));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_NEWS);
	while(pvDatenSatz){
		FeldWert(TAB_NEWS, pvDatenSatz, SPL_NEWS_ULNUMMER, pRePagServer);
		FeldWert(TAB_NEWS, pvDatenSatz, SPL_NEWS_ULEMPFANGER, pRePagServer);
		FeldWert(TAB_NEWS, pvDatenSatz, SPL_NEWS_USTEXT, pRePagServer);
		FeldWert(TAB_NEWS, pvDatenSatz, SPL_NEWS_ZGELESEN, pRePagServer);
		NachsterDatenSatz(TAB_NEWS, pvDatenSatz);
	}
	DatenSatzEnde(TAB_NEWS);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabNews", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabNewsTexte(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_NEWSTEXTE; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_NEWSTEXTE); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_NEWSTEXTE), TabSpaltenAnzahl(TAB_NEWSTEXTE));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_NEWSTEXTE);
	while(pvDatenSatz){
		FeldWert(TAB_NEWSTEXTE, pvDatenSatz, SPL_NEWSTEXTE_USTEXT, pRePagServer);
		FeldWert(TAB_NEWSTEXTE, pvDatenSatz, SPL_NEWSTEXTE_ZDATUM, pRePagServer);
		FeldWert(TAB_NEWSTEXTE, pvDatenSatz, SPL_NEWSTEXTE_KSBETREFF, pRePagServer);
		FeldWert(TAB_NEWSTEXTE, pvDatenSatz, SPL_NEWSTEXTE_MSMEMO, pRePagServer);
		NachsterDatenSatz(TAB_NEWSTEXTE, pvDatenSatz);
	}
	DatenSatzEnde(TAB_NEWSTEXTE);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabNewsTexte", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabProgramme(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_PROGRAMME; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_PROGRAMME); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_PROGRAMME), TabSpaltenAnzahl(TAB_PROGRAMME));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_PROGRAMME);
	while(pvDatenSatz){
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_UCNUMMER, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSNAME, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSVERSION, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSUSER, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSPFAD, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSPASSWORT, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSSERVER, pRePagServer);
		NachsterDatenSatz(TAB_PROGRAMME, pvDatenSatz);
	}
	DatenSatzEnde(TAB_PROGRAMME);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabProgramme", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::TabUpdates(COProtokollServer* pRePagServer)
{
	BYTE ucTemp = TAB_UPDATES; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	BYTE ucSpalten = TabSpaltenAnzahl(TAB_UPDATES); pRePagServer->Schreibe(&ucSpalten, BY_BYTE);
	ucTemp = 0; pRePagServer->Schreibe(&ucTemp, BY_BYTE);
	pRePagServer->Schreibe(TabStatusSpalten(TAB_UPDATES), TabSpaltenAnzahl(TAB_UPDATES));
	for(ucTemp = 0; ucTemp < ucSpalten; ucTemp++) pRePagServer->Schreibe(&ucTemp, BY_BYTE);

	void* pvDatenSatz = ErsterDatenSatz(TAB_UPDATES);
	while(pvDatenSatz){
		FeldWert(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSPROGRAMM, pRePagServer);
		FeldWert(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSVERSION, pRePagServer);
		FeldWert(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_ZDATUM, pRePagServer);
		FeldWert(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSDATEIEN, pRePagServer);
		FeldWert(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_BGESPERRT, pRePagServer);
		NachsterDatenSatz(TAB_UPDATES, pvDatenSatz);
	}
	DatenSatzEnde(TAB_UPDATES);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei TabUpdates", pRePagServer->ucInfo);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::Benutzer_NeueSitzung(COProtokollServer* pRePagServer, COStringA* pasBenutzername, unsigned long& ulBenutzer, bool& bGesperrt)
{
	void* pvDatensatz;
	BSTSucheAnfang(TAB_ANMELDUNG);
	if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_KSBENUTZERNAME, pvDatensatz, pasBenutzername, pRePagServer->ucInfo)){
		FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_ULBENUTZER, &ulBenutzer, pRePagServer->ucInfo);
		FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_BGESPERRT, &bGesperrt, pRePagServer->ucInfo);
	}
	BSTSucheEnde(TAB_ANMELDUNG);
	if(pRePagServer->ucInfo){ FehlerEintrag(pBasisServer->asName, "Fehler bei Benutzer_NeueSitzung", pRePagServer->ucInfo); return false; }
	return true;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::Programme_NeueSitzung(COProtokollServer* pRePagServer, COStringA* pasProgVersion, unsigned char& ucProgramm)
{
	COStringA asProgName;
	if(SuchProgramm(pRePagServer, ucProgramm, &asProgName)){
		if(!SuchUpdates(pRePagServer, &asProgName, pasProgVersion)) return true;
	}
	return false;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::SuchProgramm(COProtokollServer* pRePagServer, unsigned char& ucProgramm, COStringA* pasProgName)
{
	void* pvDatensatz;
	BSTSucheAnfang(TAB_PROGRAMME);
	if(!BSTSuche(TAB_PROGRAMME, BST_PROGRAMME_UCNUMMER, pvDatensatz, &ucProgramm, pRePagServer->ucInfo)){
		FeldWertString(TAB_PROGRAMME, pvDatensatz, SPL_PROGRAMME_KSNAME, pasProgName, pRePagServer->ucInfo);
		BSTSucheEnde(TAB_PROGRAMME); return true;
	}
	BSTSucheEnde(TAB_PROGRAMME);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei SuchProgramm", pRePagServer->ucInfo);
	return false;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::SuchUpdates(COProtokollServer* pRePagServer, COStringA* pasProgName, COStringA* pasVersion)
{
	void* pvDatensatz; COStringA* vasSuchProgramm = COStringAV(); COStringA* vasSuchVersion = COStringAV(); bool bgesperrt;
	BSTSucheAnfang(TAB_UPDATES);
	if(!BSTSuche(TAB_UPDATES, BST_UPDATES_KSPROGRAMM, pvDatensatz, pasProgName, pRePagServer->ucInfo)){
		while(pvDatensatz){
			if(*FeldWertString(TAB_UPDATES, pvDatensatz, SPL_UPDATES_KSVERSION, vasSuchVersion, pRePagServer->ucInfo) == *pasVersion){
				FeldWert(TAB_UPDATES, pvDatensatz, SPL_UPDATES_BGESPERRT, &bgesperrt, pRePagServer->ucInfo);
				BSTSucheEnde(TAB_UPDATES);
				VMFreiV(vasSuchProgramm); VMFreiV(vasSuchVersion);
				return bgesperrt;
			}
			NachsterDatenSatz(TAB_UPDATES, pvDatensatz);
			if(pvDatensatz && *FeldWertString(TAB_UPDATES, pvDatensatz, SPL_UPDATES_KSPROGRAMM, vasSuchProgramm, pRePagServer->ucInfo) != *pasProgName) break;
		}
	}
	BSTSucheEnde(TAB_UPDATES);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei SuchUpdates", pRePagServer->ucInfo);
	VMFreiV(vasSuchProgramm); VMFreiV(vasSuchVersion);
	return true;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::Berechtigung_NeueSitzung(COProtokollServer* pRePagServer, unsigned long& ulBenutzer, unsigned char& ucProgramm, unsigned char& ucRechte)
{
	void* pvDatensatz; BYTE ucSuchProgramm; ULONG ulSuchBenutzer; ucRechte = 0;
	BSTSucheAnfang(TAB_BERECHTIGUNG);
	if(!BSTSuche(TAB_BERECHTIGUNG, BST_BERECHTIGUNG_ULBENUTZER, pvDatensatz, &ulBenutzer, pRePagServer->ucInfo)){
		while(pvDatensatz){
			if(*(PBYTE)FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_UCPROGRAMM, &ucSuchProgramm, pRePagServer->ucInfo) == ucProgramm){
				FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_UCRECHTE, &ucRechte, pRePagServer->ucInfo);
				BSTSucheEnde(TAB_BERECHTIGUNG); return true;
			}
			NachsterDatenSatz(TAB_BERECHTIGUNG, pvDatensatz);
			if(pvDatensatz && *(PULONG)FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_ULBENUTZER, &ulSuchBenutzer, pRePagServer->ucInfo) != ulBenutzer) break;
		}
	}
	BSTSucheEnde(TAB_BERECHTIGUNG);
	if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei Berechtigung_NeueSitzung", pRePagServer->ucInfo);
	return false;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COLoginServer::Benutzer_Anmeldung(COProtokollServer* pRePagServer, COStringA* pasPasswort, bool& bPassFalsch, bool& bgesperrt)
{
	if(pRePagServer->ulBenutzer != 1){
		void* pvDatensatz;
		BSTSucheAnfang(TAB_ANMELDUNG);
		if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, pvDatensatz, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
			FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_BFALSCHPASS, &bPassFalsch, pRePagServer->ucInfo);
			FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_BGESPERRT, &bgesperrt, pRePagServer->ucInfo);
		}
		BSTSucheEnde(TAB_ANMELDUNG);

		BSTSucheAnfang(TAB_PASSWORT);
		if(!BSTSuche(TAB_PASSWORT, BST_PASSWORT_ULBENUTZER, pvDatensatz, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
			FeldWertString(TAB_PASSWORT, pvDatensatz, SPL_PASSWORT_KSPASSWORT, pasPasswort, pRePagServer->ucInfo);
			BSTSucheEnde(TAB_PASSWORT); return true;
		}
		BSTSucheEnde(TAB_PASSWORT);
		if(pRePagServer->ucInfo) FehlerEintrag(pBasisServer->asName, "Fehler bei Benutzer_Anmeldung", pRePagServer->ucInfo);
	}
	else{
		*pasPasswort = "test"; // lass dir etwas eigenes einfallen
		bPassFalsch = false; bgesperrt = false; return true;
	}
	return false;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::PassFalschZuruck(COProtokollServer* pRePagServer)
{
	STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_ANMELDUNG;
	BSTSucheAnfang(stDSAndern);
	if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, stDSAndern.pvDatenSatz, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
		BYTE ucPassFalsch = 0;
		stDSAndern.ulBytes++;
		stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange = BY_BOOL;
		stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange);
		MemCopy(stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].vbWert, &ucPassFalsch, stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange);
		stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange;

		if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei PassFalschZuruck /Fehlerstelle 1", pRePagServer->ucInfo);
	}
	BSTSucheEnde(stDSAndern);

	ULONG ulSuchBenutzer;
	for(BYTE ucFehler = 0; ucFehler < 3; ucFehler++){
		STDSLoschen stDSLoschen; stDSLoschen.ucTabelle = TAB_FALSCHPASS;
		FelderErstellen(stDSLoschen);

		ErsterDatenSatz(stDSLoschen);
		while(stDSLoschen.pvDatenSatz){
			if(*(PULONG)FeldWert(TAB_FALSCHPASS, stDSLoschen.pvDatenSatz, SPL_FALSCHPASS_ULBENUTZER, &ulSuchBenutzer, pRePagServer->ucInfo) == pRePagServer->ulBenutzer){
				if(TabelleAndern(stDSLoschen, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei PassFalschZuruck /Fehlerstelle 2", pRePagServer->ucInfo);
				AnderungFreigeben(stDSLoschen);	break;
			}
			else if(ulSuchBenutzer > pRePagServer->ulBenutzer){ ucFehler = 3; break; }
			NachsterDatenSatz(stDSLoschen);
		}
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::Login_Anmeldung(COProtokollServer* pRePagServer, COTime* pzDatum, unsigned char& ucProgramm, COStringA* pasCompuName, COStringA* pasinternIPNummer)
{
	STDSEinfugen stDSEinfugen; stDSEinfugen.ucTabelle = TAB_LOGINLOGOUT;
	FelderErstellen(stDSEinfugen);

	char c8Zeit[8]; pzDatum->Read(c8Zeit);
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGIN].vbWert, c8Zeit, stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGIN].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGIN].ulLange;

	COTime zLogout; zLogout.Read(c8Zeit);
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].vbWert, c8Zeit, stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange;

	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ULBENUTZER].vbWert, &pRePagServer->ulBenutzer, stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ULBENUTZER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_ULBENUTZER].ulLange;

	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_UCPROGRAMM].vbWert, &ucProgramm, stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_UCPROGRAMM].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_UCPROGRAMM].ulLange;

	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].ulLange = pasCompuName->Length();
	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].vbWert, pasCompuName->c_Str(), stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSCOMPUTER].ulLange; stDSEinfugen.ulBytes++;

#pragma warning(disable : 4996)
	COStringA asRemoteIP; char c46IPBuffer[46]; ZeroMem(c46IPBuffer, 46);
	if(!pRePagServer->bIPV6) asRemoteIP = inet_ntop(AF_INET, &((sockaddr_in*)pRePagServer->pstSockAdresse->vbSockaddr)->sin_addr, c46IPBuffer, 16);
	else asRemoteIP = inet_ntop(AF_INET6, &((sockaddr_in6*)pRePagServer->pstSockAdresse->vbSockaddr)->sin6_addr, c46IPBuffer, 46);
	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].ulLange = asRemoteIP.Length();
	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].vbWert, asRemoteIP.c_Str(), stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSEXTERNIPNUMMER].ulLange; stDSEinfugen.ulBytes++;

	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].ulLange = pasinternIPNummer->Length();
	stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].vbWert, pasinternIPNummer->c_Str(), stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_KSINTERNIPNUMMER].ulLange; stDSEinfugen.ulBytes++;

	BYTE ucSystem = 0;
	MemCopy(stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].vbWert, &ucSystem, stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange;

	if(TabelleAndern(stDSEinfugen, pRePagServer->ucInfo))	FehlerEintrag(pBasisServer->asName, "Fehler bei Login_Anmeldung", pRePagServer->ucInfo);
	AnderungFreigeben(stDSEinfugen);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::PassFalsch(COProtokollServer* pRePagServer, COStringA* pasPasswort, BYTE& ucProgramm, COStringA* pasCompuName)
{
	STDSEinfugen stDSEinfugen; stDSEinfugen.ucTabelle = TAB_FALSCHPASS;
	FelderErstellen(stDSEinfugen);

	COTime* vzDatum = COTimeV(); vzDatum->Now(); char c8Zeit[8]; vzDatum->Read(c8Zeit); VMFreiV(vzDatum);
	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ZDATUM].vbWert, c8Zeit, stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ZDATUM].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ZDATUM].ulLange;

	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ULBENUTZER].vbWert, &pRePagServer->ulBenutzer, stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ULBENUTZER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_ULBENUTZER].ulLange;

	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].ulLange = pasPasswort->Length();
	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].vbWert, pasPasswort->c_Str(), stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSPASSWORT].ulLange; stDSEinfugen.ulBytes++;

	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_UCPROGRAMM].vbWert, &ucProgramm, stDSEinfugen.vpstFelder[SPL_FALSCHPASS_UCPROGRAMM].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_UCPROGRAMM].ulLange;

	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].ulLange = pasCompuName->Length();
	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].vbWert, pasCompuName->c_Str(), stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSCOMPUTER].ulLange; stDSEinfugen.ulBytes++;

	COStringA* vasRemoteIP; char c46IPBuffer[46]; ZeroMem(c46IPBuffer, 46);
	if(!pRePagServer->bIPV6) vasRemoteIP = COStringAV(inet_ntop(AF_INET, &((sockaddr_in*)pRePagServer->pstSockAdresse->vbSockaddr)->sin_addr, c46IPBuffer, 16));
	else vasRemoteIP = COStringAV(inet_ntop(AF_INET6, &((sockaddr_in6*)pRePagServer->pstSockAdresse->vbSockaddr)->sin6_addr, c46IPBuffer, 46));
	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].ulLange = vasRemoteIP->Length();
	stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].vbWert = VMBlock(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].ulLange);
	MemCopy(stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].vbWert, vasRemoteIP->c_Str(), stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].ulLange);
	stDSEinfugen.ulBytes += stDSEinfugen.vpstFelder[SPL_FALSCHPASS_KSIPNUMMER].ulLange; stDSEinfugen.ulBytes++;
	VMFreiV(vasRemoteIP);

	if(TabelleAndern(stDSEinfugen, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei PassFalsch /Fehlerstelle 1", pRePagServer->ucInfo);

	void* pvDatensatz; BYTE ucVersuche = 0; ULONG ulSuchBenutzer;
	pvDatensatz = ErsterDatenSatz(TAB_FALSCHPASS);
	while(pvDatensatz){
		if(*(PULONG)FeldWert(TAB_FALSCHPASS, pvDatensatz, SPL_FALSCHPASS_ULBENUTZER, &ulSuchBenutzer, pRePagServer->ucInfo) == pRePagServer->ulBenutzer) ucVersuche++;
		else if(ucVersuche) break;
		if(ucVersuche == 3) break;
		NachsterDatenSatz(TAB_FALSCHPASS, pvDatensatz);
	}
	DatenSatzEnde(TAB_FALSCHPASS);

	if(ucVersuche == 1){
		STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_ANMELDUNG;
		BSTSucheAnfang(stDSAndern);
		if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, stDSAndern.pvDatenSatz, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
			BYTE ucTemp = 1;
			stDSAndern.ulBytes++;
			stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange = BY_BOOL;
			stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange);
			MemCopy(stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].vbWert, &ucTemp, stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange);
			stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange;

			if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei PassFalsch /Fehlerstelle 3", pRePagServer->ucInfo);
		}
		BSTSucheEnde(stDSAndern);
	}
	else if(ucVersuche == 3){
		STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_ANMELDUNG;
		BSTSucheAnfang(stDSAndern);
		if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, stDSAndern.pvDatenSatz, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
			BYTE ucTemp = 1;
			stDSAndern.ulBytes++;
			stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].ulLange = BY_BOOL;
			stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].ulLange);
			MemCopy(stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].vbWert, &ucTemp, stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].ulLange);
			stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_ANMELDUNG_BGESPERRT].ulLange;

			if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei PassFalsch /Fehlerstelle 4", pRePagServer->ucInfo);
		}
		BSTSucheEnde(stDSAndern);
	}
	if(ucVersuche < 3) pRePagServer->ucInfo = 2;
	else pRePagServer->ucInfo = 1;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::Benutzer_Abmeldung(COProtokollServer* pRePagServer, unsigned long& ulBenutzer, COTime* pzLogin, unsigned char ucSystem)
{
	STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_LOGINLOGOUT;
	FelderErstellen(stDSAndern);

	COTime* vzDatum = COTimeV(); ULONG ulSuchBenutzer; char c8Zeit[8];
	ErsterDatenSatz(stDSAndern);
	while(stDSAndern.pvDatenSatz){
		if(*(COTime*)FeldWertZeit(TAB_LOGINLOGOUT, stDSAndern.pvDatenSatz, SPL_LOGINLOGOUT_ZLOGIN, vzDatum, pRePagServer->ucInfo) == *pzLogin
				&& *(PULONG)FeldWert(TAB_LOGINLOGOUT, stDSAndern.pvDatenSatz, SPL_LOGINLOGOUT_ULBENUTZER, &ulSuchBenutzer, pRePagServer->ucInfo) == ulBenutzer){
			vzDatum->Now(); vzDatum->Read(c8Zeit);
			stDSAndern.ulBytes++;
			stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange = BY_TIME;
			stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange);
			MemCopy(stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].vbWert, c8Zeit, stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange);
			stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_LOGINLOGOUT_ZLOGOUT].ulLange;

			stDSAndern.ulBytes++;
			stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange = BY_BOOL;
			stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange);
			MemCopy(stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].vbWert, &ucSystem, stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange);
			stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_LOGINLOGOUT_BSYSTEM].ulLange;

			if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei Benutzer_Abmeldung /Fehlerstelle 1", pRePagServer->ucInfo);
			break;
		}
		else if(*vzDatum < *pzLogin) break;
		NachsterDatenSatz(stDSAndern);
	}
	DatenSatzEnde(stDSAndern);
	VMFreiV(vzDatum);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::AdminNews_Loschen(COProtokollServer* pRePagServer)
{
	ULONG ulNews;
	while(pRePagServer->ulBytes){
		pRePagServer->Lese(&ulNews, BY_ULONG);

		STDSLoschen stDSLoschen; stDSLoschen.ucTabelle = TAB_NEWS;
		FelderErstellen(stDSLoschen);

		ErsterDatenSatz(stDSLoschen); ULONG ulSuchNews; ULONG ulTemp;
		while(stDSLoschen.pvDatenSatz){
			if(*(PULONG)FeldWert(TAB_NEWS, stDSLoschen.pvDatenSatz, SPL_NEWS_ULNUMMER, &ulSuchNews, pRePagServer->ucInfo) == ulNews &&
					*(PULONG)FeldWert(TAB_NEWS, stDSLoschen.pvDatenSatz, SPL_NEWS_ULEMPFANGER, &ulTemp, pRePagServer->ucInfo) == pRePagServer->ulBenutzer){
				if(TabelleAndern(stDSLoschen, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei AdminNews_Loschen /Fehlerstelle 1", pRePagServer->ucInfo);
				break;
			}
			NachsterDatenSatz(stDSLoschen);
		}
		DatenSatzEnde(stDSLoschen);
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::AdminNews_Lesen(COProtokollServer* pRePagServer)
{
	STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_NEWS;

	ErsterDatenSatz(stDSAndern); void* pvDatenSatz_NewsTexte;
	ULONG ulSuchBenutzer; USHORT usText, usSuchText; COTime* vzDatum = COTimeV(); char c8Zeit[8];
	while(stDSAndern.pvDatenSatz){
		if(*(PULONG)FeldWert(TAB_NEWS, stDSAndern.pvDatenSatz, SPL_NEWS_ULEMPFANGER, &ulSuchBenutzer, pRePagServer->ucInfo) == pRePagServer->ulBenutzer){
			FeldWert(TAB_NEWS, stDSAndern.pvDatenSatz, SPL_NEWS_USTEXT, &usText, pRePagServer->ucInfo);

			pvDatenSatz_NewsTexte = ErsterDatenSatz(TAB_NEWSTEXTE);
			while(pvDatenSatz_NewsTexte){
				if(*(PUSHORT)FeldWert(TAB_NEWSTEXTE, pvDatenSatz_NewsTexte, SPL_NEWSTEXTE_USTEXT, &usSuchText, pRePagServer->ucInfo) == usText){
					FeldWert(TAB_NEWS, stDSAndern.pvDatenSatz, SPL_NEWS_ULNUMMER, pRePagServer);
					FeldWert(TAB_NEWSTEXTE, pvDatenSatz_NewsTexte, SPL_NEWSTEXTE_ZDATUM, pRePagServer);
					FeldWert(TAB_NEWSTEXTE, pvDatenSatz_NewsTexte, SPL_NEWSTEXTE_KSBETREFF, pRePagServer);
					FeldWert(TAB_NEWSTEXTE, pvDatenSatz_NewsTexte, SPL_NEWSTEXTE_MSMEMO, pRePagServer);
				}
				NachsterDatenSatz(TAB_NEWSTEXTE, pvDatenSatz_NewsTexte);
			}
			DatenSatzEnde(TAB_NEWSTEXTE);

			FelderErstellen_DSErhalten(stDSAndern);

			vzDatum->Now(); vzDatum->Read(c8Zeit);
			stDSAndern.ulBytes++;
			stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].ulLange = BY_TIME;
			stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].vbWert = VMBlock(stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].ulLange);
			MemCopy(stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].vbWert, c8Zeit, stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].ulLange);
			stDSAndern.ulBytes += stDSAndern.vpstFelder[SPL_NEWS_ZGELESEN].ulLange;

			if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)) FehlerEintrag(pBasisServer->asName, "Fehler bei AdminNews_Lesen /Fehlerstelle 2", pRePagServer->ucInfo);
			FelderLoschen(stDSAndern);
		}
		NachsterDatenSatz(stDSAndern);
	}
	AnderungFreigeben(TAB_NEWS); VMFreiV(vzDatum);
	if(!pRePagServer->ulBytes) pRePagServer->ucInfo = DB_KEINEDATEN;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::ProgVersion(COProtokollServer* pRePagServer, COList* plProgramme)
{
	void* pvProgramme = plProgramme->IteratorToBegin(); void* pvDatenSatz; COStringA asSuchProgramm; COStringA asVersion;

	while(pvProgramme){
		pvDatenSatz = ErsterDatenSatz(TAB_PROGRAMME); asVersion = "";
		while(pvDatenSatz){
			if(*FeldWertString(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSNAME, &asSuchProgramm, pRePagServer->ucInfo) == *(COStringA*)plProgramme->Element(pvProgramme)){
				FeldWertString(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSVERSION, &asVersion, pRePagServer->ucInfo);
				pRePagServer->SchreibeStringA(&asVersion, FT_SHORTSTR);
				break;
			}
			NachsterDatenSatz(TAB_PROGRAMME, pvDatenSatz);
		}
		if(!asVersion.Length()){ asVersion = "unbekannt"; pRePagServer->SchreibeStringA(&asVersion, FT_SHORTSTR); }
		DatenSatzEnde(TAB_PROGRAMME);

		VMFreiV((COStringA*)plProgramme->Element(pvProgramme));
		plProgramme->DeleteFirstElement(pvProgramme, false);
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
COList* __vectorcall COLoginServer::Update_Dateien(COProtokollServer* pRePagServer, COStringA* pasProgName, COStringA* pasVersion)
{
	COList* vlasDateien = COListV(false); COStringA* vasSuchProgramm = COStringAV(); COStringA* vasSuchVersion = COStringAV();
	bool bNachste = false; bool bGefunden = false;

	void* pvDatenSatz = ErsterDatenSatz(TAB_UPDATES);
	while(pvDatenSatz){
		if(*FeldWertString(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSPROGRAMM, vasSuchProgramm, pRePagServer->ucInfo) == *pasProgName){
			if(!bNachste){
				if(*FeldWertString(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSVERSION, vasSuchVersion, pRePagServer->ucInfo) == *pasVersion){
					bNachste = true; bGefunden = true;
				}
			}
			else{
				COStringA* vasDateien = COStringAV();
				FeldWertString(TAB_UPDATES, pvDatenSatz, SPL_UPDATES_KSDATEIEN, vasDateien, pRePagServer->ucInfo);
				vlasDateien->ToEnd(vasDateien);
			}
		}
		else if(bGefunden) break;
		NachsterDatenSatz(TAB_UPDATES, pvDatenSatz);
	}
	DatenSatzEnde(TAB_UPDATES);
	VMFreiV(vasSuchProgramm); VMFreiV(vasSuchVersion);
	return vlasDateien;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::Update_Programm(COProtokollServer* pRePagServer, COStringA* pasProgName)
{
	COStringA* vasSuchProgramm = COStringAV();

	void* pvDatenSatz = ErsterDatenSatz(TAB_PROGRAMME);
	while(pvDatenSatz){
		if(*FeldWertString(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSNAME, vasSuchProgramm, pRePagServer->ucInfo) == *pasProgName){
			FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSVERSION, pRePagServer);
			FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSSERVER, pRePagServer);
			FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSPFAD, pRePagServer);
			FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSUSER, pRePagServer);
			FeldWert(TAB_PROGRAMME, pvDatenSatz, SPL_PROGRAMME_KSPASSWORT, pRePagServer);
			break;
		}
		NachsterDatenSatz(TAB_PROGRAMME, pvDatenSatz);
	}
	DatenSatzEnde(TAB_PROGRAMME);
	VMFreiV(vasSuchProgramm);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::LoginLogout(COProtokollServer* pRePagServer)
{
	if(pRePagServer->Empfangen()){
		void* pvDatensatz; COTime* vzDatum = COTimeV(); COTime* vzVonDatum = COTimeV(); COTime* vzBisDatum = COTimeV();

		pRePagServer->LeseZeit(vzVonDatum);
		pRePagServer->LeseZeit(vzBisDatum);

		pRePagServer->NeueSendung();

		pvDatensatz = ErsterDatenSatz(TAB_LOGINLOGOUT);
		while(pvDatensatz){
			FeldWertZeit(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_ZLOGIN, vzDatum, pRePagServer->ucInfo);
			if(*vzDatum >= *vzVonDatum && *vzDatum <= *vzBisDatum){
				pRePagServer->SchreibeZeit(vzDatum);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_ZLOGOUT, pRePagServer);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_ULBENUTZER, pRePagServer);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_UCPROGRAMM, pRePagServer);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_KSCOMPUTER, pRePagServer);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_KSEXTERNIPNUMMER, pRePagServer);
				FeldWert(TAB_LOGINLOGOUT, pvDatensatz, SPL_LOGINLOGOUT_BSYSTEM, pRePagServer);
				if(*vzDatum < *vzVonDatum) break;
			}
			NachsterDatenSatz(TAB_LOGINLOGOUT, pvDatensatz);
		}
		DatenSatzEnde(TAB_LOGINLOGOUT);
		if(!pRePagServer->ulBytes) pRePagServer->ucInfo = DB_KEINEDATEN;
		VMFreiV(vzVonDatum); VMFreiV(vzBisDatum); VMFreiV(vzDatum);
	}
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerVorgabe(COProtokollServer* pRePagServer)
{
	pRePagServer->NeueSendung();
	void* pvDatensatz;
	BYTE ucGruppen = (BYTE)TabDSAnzahl(TAB_GRUPPEN); pRePagServer->Schreibe(&ucGruppen, BY_BYTE);

	pvDatensatz = ErsterDatenSatz(TAB_GRUPPEN);
	while(pvDatensatz){
		FeldWert(TAB_GRUPPEN, pvDatensatz, SPL_GRUPPEN_KSNAME, pRePagServer);
		FeldWert(TAB_GRUPPEN, pvDatensatz, SPL_GRUPPEN_UCNUMMER, pRePagServer);
		NachsterDatenSatz(TAB_GRUPPEN, pvDatensatz);
	}
	DatenSatzEnde(TAB_GRUPPEN);

	pvDatensatz = ErsterDatenSatz(TAB_PROGRAMME);
	while(pvDatensatz){
		FeldWert(TAB_PROGRAMME, pvDatensatz, SPL_PROGRAMME_KSNAME, pRePagServer);
		FeldWert(TAB_PROGRAMME, pvDatensatz, SPL_PROGRAMME_UCNUMMER, pRePagServer);
		NachsterDatenSatz(TAB_PROGRAMME, pvDatensatz);
	}
	DatenSatzEnde(TAB_PROGRAMME);
	pRePagServer->Senden();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::SuchBenutzer(COProtokollServer* pRePagServer, unsigned char& ucSuchSpalte, COStringA* vasDBParam)
{
	BYTE ucEnthalten = 0, ucWurzel = 0, ucPosition; void* pvDatenSatz; ULONG ulSuch, ulSuchParam, ulSuchParam_1; COStringA* vasSuch = COStringAV(); char c12Zahl[12];
	switch(ucSuchSpalte){
		case 0: if(!Parsen(ucEnthalten, ucWurzel, TAB_ANMELDUNG, SPL_ANMELDUNG_KSBENUTZERNAME, vasDBParam, pRePagServer)){
			switch(ucEnthalten){
				case 0:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						if(*FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo) == *vasDBParam){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 1:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContainRight(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 2: 
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContainLeft(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 3:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContain(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 4:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
						SuchBenutzer_Nachname(pRePagServer, ulSuch);
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 5:
					BSTSucheAnfang(TAB_ANMELDUNG);
					if(!BSTSuche(TAB_ANMELDUNG, ucWurzel, pvDatenSatz, vasDBParam, pRePagServer->ucInfo)){
						pRePagServer->SchreibeStringA(vasDBParam, FT_SHORTSTR);
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
						SuchBenutzer_Nachname(pRePagServer, ulSuch);
					}
					BSTSucheEnde(TAB_ANMELDUNG); break;
				case 6:
					BSTSucheAnfang(TAB_ANMELDUNG);
					if(!BSTSuche(TAB_ANMELDUNG, ucWurzel, pvDatenSatz, vasDBParam, pRePagServer->ucInfo)){
						do{
							pRePagServer->SchreibeStringA(vasDBParam, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
							NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
						}
						while(*FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo) == *vasDBParam);
					}
					BSTSucheEnde(TAB_ANMELDUNG); break;
				case 7:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo);
						if(StrCompare(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length()) == -1){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 8:
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWertString(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, vasSuch, pRePagServer->ucInfo);
						if(StrCompare(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length()) == 1){
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
			}
		}
		break;
		case 1: if(!Parsen(ucEnthalten, ucWurzel, TAB_ANMELDUNG, SPL_ANMELDUNG_ULBENUTZER, vasDBParam, pRePagServer)){
			switch(ucEnthalten){
				case 0: vasDBParam->ULONG(ulSuchParam); pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						if(*(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo) == ulSuchParam){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 1: pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						*vasSuch = ULONGtoCHAR(c12Zahl, *(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo));
						if(StrContainRight(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 2: pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						*vasSuch = ULONGtoCHAR(c12Zahl, *(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo));
						if(StrContainLeft(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 3: pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						*vasSuch = ULONGtoCHAR(c12Zahl, *(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo));
						if(StrContain(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG);	break;
				case 4: pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo); pRePagServer->Schreibe(&ulSuch, BY_ULONG);
						SuchBenutzer_Nachname(pRePagServer, ulSuch);
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 5: vasDBParam->ULONG(ulSuchParam);
					BSTSucheAnfang(TAB_ANMELDUNG);
					if(!BSTSuche(TAB_ANMELDUNG, ucWurzel, pvDatenSatz, &ulSuchParam, pRePagServer->ucInfo)){
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
						FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
						SuchBenutzer_Nachname(pRePagServer, ulSuchParam);
					}
					BSTSucheEnde(TAB_ANMELDUNG); break;
				case 6: vasDBParam->ULONG(ulSuchParam);
					BSTSucheAnfang(TAB_ANMELDUNG);
					if(!BSTSuche(TAB_ANMELDUNG, ucWurzel, pvDatenSatz, &ulSuchParam, pRePagServer->ucInfo)){
						do{
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuchParam);
							NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
						}
						while(*(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo) == ulSuchParam);
					}
					BSTSucheEnde(TAB_ANMELDUNG); break;
				case 7: vasDBParam->ULONG(ulSuchParam); pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						if(*(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo) > ulSuchParam){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuchParam);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 8: vasDBParam->ULONG(ulSuchParam); pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						if(*(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo) < ulSuchParam){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuchParam);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
				case 9: ucPosition = (BYTE)vasDBParam->SearchCharacters("&");
					vasDBParam->SubString(vasSuch, 1, ucPosition - 1)->ULONG(ulSuchParam);
					vasDBParam->SubString(vasSuch, ucPosition + 1, vasDBParam->Length())->ULONG(ulSuchParam_1);
					pvDatenSatz = ErsterDatenSatz(TAB_ANMELDUNG);
					while(pvDatenSatz){
						if(*(PULONG)FeldWertS(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulSuch, pRePagServer->ucInfo) >= ulSuchParam && ulSuch <= ulSuchParam_1){
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
							FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, pRePagServer);
							SuchBenutzer_Nachname(pRePagServer, ulSuch);
						}
						NachsterDatenSatz(TAB_ANMELDUNG, pvDatenSatz);
					}
					DatenSatzEnde(TAB_ANMELDUNG); break;
			}
		}
						break;
		case 2: if(!Parsen(ucEnthalten, ucWurzel, TAB_BENUTZER, SPL_BENUTZER_KSNACHNAME, vasDBParam, pRePagServer)){
			switch(ucEnthalten){
				case 0: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						if(*FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo) == *vasDBParam){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
				case 1: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContainRight(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
				case 2: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContainLeft(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
				case 3: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo);
						if(StrContain(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length())){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
				case 4: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
						SuchBenutzer_Nummer(pRePagServer, ulSuch);
						pRePagServer->Schreibe(&ulSuch, BY_ULONG);
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER); break;
				case 5: BSTSucheAnfang(TAB_BENUTZER);
					if(!BSTSuche(TAB_BENUTZER, ucWurzel, pvDatenSatz, vasDBParam, pRePagServer->ucInfo)){
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
						SuchBenutzer_Nummer(pRePagServer, ulSuch);
						pRePagServer->Schreibe(&ulSuch, BY_ULONG);
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
						FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
					}
					BSTSucheEnde(TAB_BENUTZER); break;
				case 6: BSTSucheAnfang(TAB_BENUTZER);
					if(!BSTSuche(TAB_BENUTZER, ucWurzel, pvDatenSatz, vasDBParam, pRePagServer->ucInfo)){
						do{
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
							NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
						}
						while(*FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo) == *vasDBParam);
					}
					BSTSucheEnde(TAB_BENUTZER); break;
				case 7: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWertString(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo);
						if(StrCompare(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length()) == -1){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
				case 8: pvDatenSatz = ErsterDatenSatz(TAB_BENUTZER);
					while(pvDatenSatz){
						FeldWertStringS(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSNACHNAME, vasSuch, pRePagServer->ucInfo);
						if(StrCompare(vasSuch->c_Str(), vasSuch->Length(), vasDBParam->c_Str(), vasDBParam->Length()) == 1){
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_ULBENUTZER, &ulSuch, pRePagServer->ucInfo);
							SuchBenutzer_Nummer(pRePagServer, ulSuch);
							pRePagServer->Schreibe(&ulSuch, BY_ULONG);
							FeldWert(TAB_BENUTZER, pvDatenSatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
							pRePagServer->SchreibeStringA(vasSuch, FT_SHORTSTR);
						}
						NachsterDatenSatz(TAB_BENUTZER, pvDatenSatz);
					}
					DatenSatzEnde(TAB_BENUTZER);	break;
			}
		}
		break;
	}
	if(!pRePagServer->ulBytes && !pRePagServer->ucInfo) pRePagServer->ucInfo = DB_KEINEDATEN;
	VMFreiV(vasSuch);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::SuchBenutzer_Nachname(COProtokollServer* pRePagServer, unsigned long ulNummer)
{
	void* pvDatensatz;
	BSTSucheAnfang(TAB_BENUTZER);
	if(!BSTSuche(TAB_BENUTZER, BST_BENUTZER_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
	}
	else{
		COStringA asFehler("~Fehler");
		pRePagServer->SchreibeStringA(&asFehler, FT_SHORTSTR); pRePagServer->SchreibeStringA(&asFehler, FT_SHORTSTR);
	}
	BSTSucheEnde(TAB_BENUTZER);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::SuchBenutzer_Nummer(COProtokollServer* pRePagServer, unsigned long ulNummer)
{
	void* pvDatensatz;
	BSTSucheAnfang(TAB_ANMELDUNG);
	if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
	}
	else{ COStringA asFehler("~Fehler"); pRePagServer->SchreibeStringA(&asFehler, FT_SHORTSTR); }
	BSTSucheEnde(TAB_ANMELDUNG);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerDaten(COProtokollServer* pRePagServer, unsigned long& ulNummer)
{
	void* pvDatensatz; BYTE ucProgramm; ULONG ulBenutzer;

	BSTSucheAnfang(TAB_BENUTZER);
	if(!BSTSuche(TAB_BENUTZER, BST_BENUTZER_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSANREDE, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSTITEL, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSVORNAME, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KSNACHNAME, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_UCGRUPPE, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_MSMEMO, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_BERLOSCHEN, pRePagServer);
		FeldWert(TAB_BENUTZER, pvDatensatz, SPL_BENUTZER_KBBILD, pRePagServer);
	}
	else{ BSTSucheEnde(TAB_BENUTZER); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "Fehler in BenutzerDaten /Fehlerstelle 1", pRePagServer->ucInfo); return; }
	BSTSucheEnde(TAB_BENUTZER);

	BSTSucheAnfang(TAB_ANMELDUNG);
	if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_BFALSCHPASS, pRePagServer);
		FeldWert(TAB_ANMELDUNG, pvDatensatz, SPL_ANMELDUNG_BGESPERRT, pRePagServer);
	}
	else{ BSTSucheEnde(TAB_ANMELDUNG); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "Fehler in BenutzerDaten /Fehlerstelle 2", pRePagServer->ucInfo); return; }
	BSTSucheEnde(TAB_ANMELDUNG);

	BSTSucheAnfang(TAB_PASSWORT);
	if(!BSTSuche(TAB_PASSWORT, BST_PASSWORT_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		FeldWert(TAB_PASSWORT, pvDatensatz, SPL_PASSWORT_KSPASSWORT, pRePagServer);
	}
	else{ BSTSucheEnde(TAB_PASSWORT); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "Fehler in BenutzerDaten /Fehlerstelle 3", pRePagServer->ucInfo); return; }
	BSTSucheEnde(TAB_PASSWORT);

	BSTSucheAnfang(TAB_BERECHTIGUNG);
	if(!BSTSuche(TAB_BERECHTIGUNG, BST_BERECHTIGUNG_ULBENUTZER, pvDatensatz, &ulNummer, pRePagServer->ucInfo)){
		do{
			FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_UCPROGRAMM, &ucProgramm, pRePagServer->ucInfo); pRePagServer->Schreibe(&ucProgramm, BY_BYTE);
			FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_UCRECHTE, pRePagServer);
			BenutzerDaten_Programm(pRePagServer, ucProgramm);
			NachsterDatenSatz(TAB_BERECHTIGUNG, pvDatensatz);
		}
		while(pvDatensatz && *(PULONG)FeldWert(TAB_BERECHTIGUNG, pvDatensatz, SPL_BERECHTIGUNG_ULBENUTZER, &ulBenutzer, pRePagServer->ucInfo) == ulNummer);
	}
	else pRePagServer->ucInfo = DB_KEINFEHLER;
	BSTSucheEnde(TAB_BERECHTIGUNG);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerDaten_Programm(COProtokollServer* pRePagServer, unsigned char& ucNummer)
{
	void* pvDatensatz;
	BSTSucheAnfang(TAB_PROGRAMME);
	if(!BSTSuche(TAB_PROGRAMME, BST_PROGRAMME_UCNUMMER, pvDatensatz, &ucNummer, pRePagServer->ucInfo)) FeldWert(TAB_PROGRAMME, pvDatensatz, SPL_PROGRAMME_KSNAME, pRePagServer);
	else{ COStringA asFehler("~Fehler"); pRePagServer->SchreibeStringA(&asFehler, FT_SHORTSTR); }
	BSTSucheEnde(TAB_PROGRAMME);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerAndern(COProtokollServer* pRePagServer, unsigned long& ulNummer)
{
	COStringA asBenutzer; void* pvDatenSatz; ULONG ulBenutzer;
	pRePagServer->LeseStringA(&asBenutzer, FT_SHORTSTR);
	BSTSucheAnfang(TAB_ANMELDUNG);
	if(!BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_KSBENUTZERNAME, pvDatenSatz, &asBenutzer, pRePagServer->ucInfo)){
		if(ulNummer != *(PULONG)FeldWert(TAB_ANMELDUNG, pvDatenSatz, SPL_ANMELDUNG_ULBENUTZER, &ulBenutzer, pRePagServer->ucInfo)){
			BSTSucheEnde(TAB_ANMELDUNG); pRePagServer->ucInfo = 1; return;
		}
	}
	BSTSucheEnde(TAB_ANMELDUNG);

	STDSAndern stDSAndern_Benutzer; stDSAndern_Benutzer.ucTabelle = TAB_BENUTZER;
	BSTSucheAnfang(stDSAndern_Benutzer);
	if(!BSTSuche(stDSAndern_Benutzer, BST_BENUTZER_ULBENUTZER, &ulNummer, pRePagServer->ucInfo)){
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_KSANREDE, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_KSTITEL, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_KSVORNAME, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_KSNACHNAME, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_UCGRUPPE, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_MSMEMO, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_BERLOSCHEN, pRePagServer);
		FeldAndern(stDSAndern_Benutzer, SPL_BENUTZER_KBBILD, pRePagServer);
		if(TabelleAndern(stDSAndern_Benutzer, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSAndern_Benutzer); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 1", pRePagServer->ucInfo);  return;
		}
	}
	else{ BSTSucheEnde(stDSAndern_Benutzer); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 2", pRePagServer->ucInfo);  return; }

	STDSAndern stDSAndern_Anmeldung; stDSAndern_Anmeldung.ucTabelle = TAB_ANMELDUNG;
	BSTSucheAnfang(stDSAndern_Anmeldung);
	if(!BSTSuche(stDSAndern_Anmeldung, BST_ANMELDUNG_ULBENUTZER, &ulNummer, pRePagServer->ucInfo)){
		FeldAndern(stDSAndern_Anmeldung, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
		FeldAndern(stDSAndern_Anmeldung, SPL_ANMELDUNG_BGESPERRT, pRePagServer);

		if(TabelleAndern(stDSAndern_Anmeldung, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSAndern_Anmeldung);
			AnderungRollback(stDSAndern_Benutzer, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Benutzer); FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 3", pRePagServer->ucInfo);
			pRePagServer->ucInfo = DB_DATENFEHLER; return;
		}
	}
	else{
		BSTSucheEnde(stDSAndern_Anmeldung);
		AnderungRollback(stDSAndern_Benutzer, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Benutzer); FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 4", pRePagServer->ucInfo);
		pRePagServer->ucInfo = DB_DATENFEHLER; return;
	}

	STDSAndern stDSAndern_Passwort; stDSAndern_Passwort.ucTabelle = TAB_PASSWORT;
	BSTSucheAnfang(stDSAndern_Passwort);
	if(!BSTSuche(stDSAndern_Passwort, BST_PASSWORT_ULBENUTZER, &ulNummer, pRePagServer->ucInfo)){
		FeldAndern(stDSAndern_Passwort, SPL_PASSWORT_KSPASSWORT, pRePagServer);

		if(TabelleAndern(stDSAndern_Passwort, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSAndern_Passwort);
			AnderungRollback(stDSAndern_Benutzer, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Benutzer); 
			AnderungRollback(stDSAndern_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Anmeldung);
			pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 5", pRePagServer->ucInfo);  return;
		}
	}
	else{
		BSTSucheEnde(stDSAndern_Passwort);
		AnderungRollback(stDSAndern_Benutzer, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Benutzer);
		AnderungRollback(stDSAndern_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Anmeldung);
		pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 6", pRePagServer->ucInfo);  return;
	}

	if(pRePagServer->ulBytes){
		short sRecht_Andern = 0, sRecht_Loschen = 0, sRecht_Einfugen = 0; ULONG ulBenutzer; bool bNeuesProgramm = true;
		STDSAndern* vstDSAndern = (STDSAndern*)VMBlock(sizeof(STDSAndern) * pRePagServer->ulBytes / 2);
		STDSLoschen* vstDSLoschen = (STDSLoschen*)VMBlock(sizeof(STDSLoschen) * pRePagServer->ulBytes / 2);
		STDSEinfugen* vstDSEinfugen = (STDSEinfugen*)VMBlock(sizeof(STDSEinfugen) * pRePagServer->ulBytes / 2);
		vstDSLoschen[sRecht_Loschen].ucTabelle = TAB_BERECHTIGUNG;
		FelderErstellen(vstDSLoschen[sRecht_Loschen]);
		ErsterDatenSatz(vstDSLoschen[sRecht_Loschen]); BYTE ucProgramm_Such, ucProgramm, ucRechte_Bestand, ucRechte;
		while(vstDSLoschen[sRecht_Loschen].pvDatenSatz){
			if(*(PULONG)FeldWert(TAB_BERECHTIGUNG, vstDSLoschen[sRecht_Loschen].pvDatenSatz, SPL_BERECHTIGUNG_ULBENUTZER, &ulBenutzer, pRePagServer->ucInfo) == ulNummer){
				void* pvDatenSatz = vstDSLoschen[sRecht_Loschen].pvDatenSatz; void* pvVorherigerDS = vstDSLoschen[sRecht_Loschen].pvVorherigerDS;
				do{
					vstDSLoschen[sRecht_Loschen].pvDatenSatz = pvDatenSatz; vstDSLoschen[sRecht_Loschen].pvVorherigerDS = pvVorherigerDS;
					pRePagServer->Lese(&ucProgramm, BY_BYTE);
					do{
						if(*(PBYTE)FeldWert(TAB_BERECHTIGUNG, vstDSLoschen[sRecht_Loschen].pvDatenSatz, SPL_BERECHTIGUNG_UCPROGRAMM, &ucProgramm_Such, pRePagServer->ucInfo) == ucProgramm){
							pRePagServer->Lese(&ucRechte, BY_BYTE);
							FeldWert(TAB_BERECHTIGUNG, vstDSLoschen[sRecht_Loschen].pvDatenSatz, SPL_BERECHTIGUNG_UCRECHTE, &ucRechte_Bestand, pRePagServer->ucInfo);
							if(!ucRechte){  // Programm wird gelöscht
								if(ucRechte_Bestand > pRePagServer->ucRechte){
									BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
									pRePagServer->ucInfo = 3; FehlerEintrag(pBasisServer->asName, "BenutzerAndern - Löschversuch von höherem Recht", pRePagServer->ucInfo);  return;
								}
								else{
									if(TabelleAndern(vstDSLoschen[sRecht_Loschen], pRePagServer->ucInfo)){
										FelderLoschen(vstDSLoschen[sRecht_Loschen]);
										BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
										pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 7", pRePagServer->ucInfo);  return;
									}
									else{
										if(vstDSLoschen[sRecht_Loschen].pvDatenSatz == pvVorherigerDS) NachsterDatenSatz(TAB_BERECHTIGUNG, pvDatenSatz);
										vstDSLoschen[++sRecht_Loschen].ucTabelle = TAB_BERECHTIGUNG; FelderErstellen(vstDSLoschen[sRecht_Loschen]);
										bNeuesProgramm = false;
									}
								}
							}
							else if(ucRechte_Bestand != ucRechte){
								if(ucRechte > pRePagServer->ucRechte && ucRechte > ucRechte_Bestand){
									BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
									pRePagServer->ucInfo = 2; FehlerEintrag(pBasisServer->asName, "BenutzerAndern - Vergabeversuch von höherem Recht", pRePagServer->ucInfo);  return;
								}
								else if(ucRechte_Bestand > pRePagServer->ucRechte && ucRechte < ucRechte_Bestand){
									BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
									pRePagServer->ucInfo = 3; FehlerEintrag(pBasisServer->asName, "BenutzerAndern - Entzugsversuch von höherem Recht", pRePagServer->ucInfo); return;
								}
								else{
									vstDSAndern[sRecht_Andern].ucTabelle = TAB_BERECHTIGUNG;
									FelderErstellen(vstDSAndern[sRecht_Andern]);
									vstDSAndern[sRecht_Andern].pvDatenSatz = vstDSLoschen[sRecht_Loschen].pvDatenSatz;

									vstDSAndern[sRecht_Andern].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange = BY_BYTE; vstDSAndern[sRecht_Andern].ulBytes++;
									vstDSAndern[sRecht_Andern].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].vbWert = VMBlock(vstDSAndern[sRecht_Andern].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange);
									*vstDSAndern[sRecht_Andern].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].vbWert = ucRechte;
									vstDSAndern[sRecht_Andern].ulBytes += vstDSAndern[sRecht_Andern].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange;

									if(TabelleAndern(vstDSAndern[sRecht_Andern], pRePagServer->ucInfo)){
										FelderLoschen(vstDSAndern[sRecht_Andern]);
										BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
										pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 8", pRePagServer->ucInfo);  return;
									}
									else{ vstDSLoschen[sRecht_Loschen].pvDatenSatz = nullptr; sRecht_Andern++; bNeuesProgramm = false; }
								}
							}
							else bNeuesProgramm = false; // Programm ist bekannt mit gleichen Recht
						}
						else NachsterDatenSatz(vstDSLoschen[sRecht_Loschen]);  // Geh genau einen weiter => neuer Benutzer
					}
					while(bNeuesProgramm && vstDSLoschen[sRecht_Loschen].pvDatenSatz
								&& *(PULONG)FeldWert(TAB_BERECHTIGUNG, vstDSLoschen[sRecht_Loschen].pvDatenSatz, SPL_BERECHTIGUNG_ULBENUTZER, &ulBenutzer, pRePagServer->ucInfo) == ulNummer);


					if(bNeuesProgramm){
						pRePagServer->Lese(&ucRechte, BY_BYTE);
						if(ucRechte){ // Neues zusätzliches Programm
							if(ucRechte <= pRePagServer->ucRechte){
								vstDSEinfugen[sRecht_Einfugen].ucTabelle = TAB_BERECHTIGUNG;
								FelderErstellen(vstDSEinfugen[sRecht_Einfugen]);
								vstDSEinfugen[sRecht_Einfugen].pvDatenSatz = vstDSLoschen[sRecht_Loschen].pvDatenSatz;
								vstDSEinfugen[sRecht_Einfugen].pvVorherigerDS = vstDSLoschen[sRecht_Loschen].pvVorherigerDS;

								MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].vbWert, &ulNummer, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange);
								vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange;

								MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].vbWert, &ucProgramm, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].ulLange);
								vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].ulLange;

								MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].vbWert, &ucRechte, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange);
								vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange;

								if(TabelleAndern(vstDSEinfugen[sRecht_Einfugen], pRePagServer->ucInfo)){
									FelderLoschen(vstDSEinfugen[sRecht_Einfugen]);
									BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
									pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 9", pRePagServer->ucInfo);  return;
								}
								else sRecht_Einfugen++;
							}
							else{
								BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
								pRePagServer->ucInfo = 2; FehlerEintrag(pBasisServer->asName, "BenutzerAndern - Vergabeversuch von höherem Recht", pRePagServer->ucInfo);  return;
							}
						}
					}
					bNeuesProgramm = true;
				}
				while(pRePagServer->ulBytes);
				break;
			}
			NachsterDatenSatz(vstDSLoschen[sRecht_Loschen]);
		}

		if(pRePagServer->ulBytes){ // Erstes Programm überhaupt
			do{
				pRePagServer->Lese(&ucProgramm, BY_BYTE); pRePagServer->Lese(&ucRechte, BY_BYTE);
				if(ucRechte){
					if(ucRechte <= pRePagServer->ucRechte){
						vstDSEinfugen[sRecht_Einfugen].ucTabelle = TAB_BERECHTIGUNG;
						FelderErstellen(vstDSEinfugen[sRecht_Einfugen]);
						vstDSEinfugen[sRecht_Einfugen].pvDatenSatz = vstDSLoschen[sRecht_Loschen].pvDatenSatz;
						vstDSEinfugen[sRecht_Einfugen].pvVorherigerDS = vstDSLoschen[sRecht_Loschen].pvVorherigerDS;

						MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].vbWert, &ulNummer, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange);
						vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange;

						MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].vbWert, &ucProgramm, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].ulLange);
						vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCPROGRAMM].ulLange;

						MemCopy(vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].vbWert, &ucRechte, vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange);
						vstDSEinfugen[sRecht_Einfugen].ulBytes += vstDSEinfugen[sRecht_Einfugen].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].ulLange;

						if(TabelleAndern(vstDSEinfugen[sRecht_Einfugen], pRePagServer->ucInfo)){
							FelderLoschen(vstDSEinfugen[sRecht_Einfugen]);
							BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
							pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "BenutzerAndern /Fehlerstelle 10", pRePagServer->ucInfo);  return;
						}
						else sRecht_Einfugen++;
					}
					else{
						BenutzerAndern_FelderLoschen(pRePagServer, vstDSAndern, sRecht_Andern, vstDSLoschen, sRecht_Loschen, vstDSEinfugen, sRecht_Einfugen, stDSAndern_Anmeldung, stDSAndern_Benutzer, stDSAndern_Passwort);
						pRePagServer->ucInfo = 2; FehlerEintrag(pBasisServer->asName, "BenutzerAndern - Vergabeversuch von höherem Recht", pRePagServer->ucInfo);  return;
					}
				}
			}
			while(pRePagServer->ulBytes);
		}

		DatenSatzEnde(TAB_BERECHTIGUNG);
		while(--sRecht_Andern >= 0) FelderLoschen(vstDSAndern[sRecht_Andern]); VMFrei(vstDSAndern);
		while(--sRecht_Loschen >= 0) FelderLoschen(vstDSLoschen[sRecht_Loschen]); VMFrei(vstDSLoschen);
		while(--sRecht_Einfugen >= 0) FelderLoschen(vstDSEinfugen[sRecht_Einfugen]); VMFrei(vstDSEinfugen);
	}
	BSTSucheEnde(stDSAndern_Passwort);
	BSTSucheEnde(stDSAndern_Benutzer);
	BSTSucheEnde(stDSAndern_Anmeldung);
	pRePagServer->SendeOK();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerAndern_FelderLoschen(COProtokollServer* pRePagServer, STDSAndern* pstDSAndern, short& sRecht_Andern, STDSLoschen* pstDSLoschen, short& sRecht_Loschen,
																													 STDSEinfugen* pstDSEinfugen, short& sRecht_Einfugen, STDSAndern& stDSAndern_Anmeldung, STDSAndern& stDSAndern_Benutzer, STDSAndern& stDSAndern_Passwort)
{
	while(pstDSAndern[--sRecht_Andern].pvDatenSatz && sRecht_Andern >= 0){
		AnderungRollback(pstDSAndern[sRecht_Andern], pRePagServer->ucInfo); FelderLoschen(pstDSAndern[sRecht_Andern]);
	} VMFrei(pstDSAndern);
	while(pstDSLoschen[--sRecht_Loschen].vpstDBRollbackFelder && sRecht_Loschen >= 0){
		AnderungRollback(pstDSLoschen[sRecht_Loschen], pRePagServer->ucInfo); FelderLoschen(pstDSLoschen[sRecht_Loschen]);
	} VMFrei(pstDSLoschen);
	while(pstDSEinfugen[--sRecht_Einfugen].pvDatenSatz && sRecht_Einfugen >= 0){
		AnderungRollback(pstDSEinfugen[sRecht_Einfugen], pRePagServer->ucInfo); FelderLoschen(pstDSEinfugen[sRecht_Einfugen]);
	} VMFrei(pstDSEinfugen);
	DatenSatzEnde(TAB_BERECHTIGUNG);
	AnderungRollback(stDSAndern_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Anmeldung);
	AnderungRollback(stDSAndern_Benutzer, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Benutzer);
	AnderungRollback(stDSAndern_Passwort, pRePagServer->ucInfo); BSTSucheEnde(stDSAndern_Passwort);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::BenutzerNeu(COProtokollServer* pRePagServer)
{
	COStringA asBenutzer;
	pRePagServer->LeseStringA(&asBenutzer, FT_SHORTSTR);

	STDSEinfugen stDSEinfugen_Anmeldung; stDSEinfugen_Anmeldung.ucTabelle = TAB_ANMELDUNG;
	BSTSucheAnfang(stDSEinfugen_Anmeldung);
	if(BSTSuche(TAB_ANMELDUNG, BST_ANMELDUNG_KSBENUTZERNAME, stDSEinfugen_Anmeldung.pvDatenSatz, &asBenutzer, pRePagServer->ucInfo)){
		STFeld stMaxFeld;
		STDSEinfugen stDSEinfugen_Benutzer; stDSEinfugen_Benutzer.ucTabelle = TAB_BENUTZER;
		FelderErstellen(stDSEinfugen_Benutzer);
		MaxFeld(stDSEinfugen_Benutzer, pRePagServer->ucInfo, stMaxFeld, SPL_BENUTZER_ULBENUTZER);

		MemCopy(stDSEinfugen_Benutzer.vpstFelder[SPL_BENUTZER_ULBENUTZER].vbWert, stMaxFeld.vbWert, stMaxFeld.ulLange);
		stDSEinfugen_Benutzer.ulBytes += stDSEinfugen_Benutzer.vpstFelder[SPL_BENUTZER_ULBENUTZER].ulLange;

		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_KSANREDE, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_KSTITEL, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_KSVORNAME, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_KSNACHNAME, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_UCGRUPPE, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_MSMEMO, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_BERLOSCHEN, pRePagServer);
		FeldEinfugen(stDSEinfugen_Benutzer, SPL_BENUTZER_KBBILD, pRePagServer);

		if(TabelleAndern(stDSEinfugen_Benutzer, pRePagServer->ucInfo)){
			AnderungFreigeben(stDSEinfugen_Benutzer); BSTSucheEnde(stDSEinfugen_Anmeldung);
			FehlerEintrag(pBasisServer->asName, "BenutzerNeu /Fehlerstelle 1", pRePagServer->ucInfo); return;
		}

		FeldEinfugen(stDSEinfugen_Anmeldung, SPL_ANMELDUNG_KSBENUTZERNAME, pRePagServer);
		FeldEinfugen(stDSEinfugen_Anmeldung, SPL_ANMELDUNG_BGESPERRT, pRePagServer);

		//stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_KSBENUTZERNAME].ulLange = asBenutzer.Length();
		//stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_KSBENUTZERNAME].vbWert = VMBlock(stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_KSBENUTZERNAME].ulLange);
		//MemCopy(stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_KSBENUTZERNAME].vbWert, asBenutzer.c_Str(), asBenutzer.Length());
		//stDSEinfugen_Anmeldung.ulBytes += stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_KSBENUTZERNAME].ulLange; stDSEinfugen_Anmeldung.ulBytes++;

		MemCopy(stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_ULBENUTZER].vbWert, stDSEinfugen_Benutzer.vpstFelder[SPL_BENUTZER_ULBENUTZER].vbWert,
						stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_ULBENUTZER].ulLange);
		stDSEinfugen_Anmeldung.ulBytes += stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_ULBENUTZER].ulLange;

		*(PBYTE)stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].vbWert = false;
		stDSEinfugen_Anmeldung.ulBytes += stDSEinfugen_Anmeldung.vpstFelder[SPL_ANMELDUNG_BFALSCHPASS].ulLange;

		if(TabelleAndern(stDSEinfugen_Anmeldung, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSEinfugen_Anmeldung);
			AnderungRollback(stDSEinfugen_Benutzer, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Benutzer); 
			FehlerEintrag(pBasisServer->asName, "BenutzerNeu /Fehlerstelle 2", pRePagServer->ucInfo); return;
		}
			
		STDSEinfugen stDSEinfugen_Passwort; stDSEinfugen_Passwort.ucTabelle = TAB_PASSWORT;
		FelderErstellen(stDSEinfugen_Passwort);
		FeldEinfugen(stDSEinfugen_Passwort, SPL_PASSWORT_KSPASSWORT, pRePagServer);

		MemCopy(stDSEinfugen_Passwort.vpstFelder[SPL_PASSWORT_ULBENUTZER].vbWert, stDSEinfugen_Benutzer.vpstFelder[SPL_BENUTZER_ULBENUTZER].vbWert,
						stDSEinfugen_Passwort.vpstFelder[SPL_PASSWORT_ULBENUTZER].ulLange);
		stDSEinfugen_Passwort.ulBytes += stDSEinfugen_Passwort.vpstFelder[SPL_PASSWORT_ULBENUTZER].ulLange;

		if(TabelleAndern(stDSEinfugen_Passwort, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSEinfugen_Passwort);
			AnderungRollback(stDSEinfugen_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSEinfugen_Anmeldung);
			AnderungRollback(stDSEinfugen_Benutzer, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Benutzer);
			FehlerEintrag(pBasisServer->asName, "BenutzerNeu /Fehlerstelle 3", pRePagServer->ucInfo); return;
		}

		STDSEinfugen* vstDSEinfugen = nullptr; short sRecht = 0;
		if(pRePagServer->ulBytes){
			vstDSEinfugen = (STDSEinfugen*)VMBlock(sizeof(STDSEinfugen) * pRePagServer->ulBytes / 2);
			do{
				vstDSEinfugen[sRecht].ucTabelle = TAB_BERECHTIGUNG;
				FelderErstellen(vstDSEinfugen[sRecht]);

				FeldEinfugen(vstDSEinfugen[sRecht], SPL_BERECHTIGUNG_UCPROGRAMM, pRePagServer);
				FeldEinfugen(vstDSEinfugen[sRecht], SPL_BERECHTIGUNG_UCRECHTE, pRePagServer);

				if(*(PBYTE)vstDSEinfugen[sRecht].vpstFelder[SPL_BERECHTIGUNG_UCRECHTE].vbWert <= pRePagServer->ucRechte){
					MemCopy(vstDSEinfugen[sRecht].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].vbWert, stDSEinfugen_Benutzer.vpstFelder[SPL_BENUTZER_ULBENUTZER].vbWert,
									vstDSEinfugen[sRecht].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange);
					vstDSEinfugen[sRecht].ulBytes += vstDSEinfugen[sRecht].vpstFelder[SPL_BERECHTIGUNG_ULBENUTZER].ulLange;

					if(TabelleAndern(vstDSEinfugen[sRecht], pRePagServer->ucInfo)){
						FelderLoschen(vstDSEinfugen[sRecht--]);
						while(sRecht >= 0){ AnderungRollback(vstDSEinfugen[sRecht], pRePagServer->ucInfo); FelderLoschen(vstDSEinfugen[sRecht--]); } VMFrei(vstDSEinfugen);
						AnderungFreigeben(TAB_BERECHTIGUNG);
						AnderungRollback(stDSEinfugen_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSEinfugen_Anmeldung);
						AnderungRollback(stDSEinfugen_Benutzer, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Benutzer);
						AnderungRollback(stDSEinfugen_Passwort, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Passwort);
						FehlerEintrag(pBasisServer->asName, "BenutzerNeu /Fehlerstelle 4", pRePagServer->ucInfo); return;
					}
					else sRecht++;
				}
				else{
					FelderLoschen(vstDSEinfugen[sRecht]);
					while(--sRecht >= 0){ AnderungRollback(vstDSEinfugen[sRecht], pRePagServer->ucInfo); FelderLoschen(vstDSEinfugen[sRecht]); } VMFrei(vstDSEinfugen);
					AnderungFreigeben(TAB_BERECHTIGUNG);
					AnderungRollback(stDSEinfugen_Anmeldung, pRePagServer->ucInfo); BSTSucheEnde(stDSEinfugen_Anmeldung);
					AnderungRollback(stDSEinfugen_Benutzer, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Benutzer);
					AnderungRollback(stDSEinfugen_Passwort, pRePagServer->ucInfo); AnderungFreigeben(stDSEinfugen_Passwort);
					pRePagServer->ucInfo = 2; FehlerEintrag(pBasisServer->asName, "BenutzerNeu - Vergabeversuch von höherem Recht", pRePagServer->ucInfo);  return;
				}
			}
			while(pRePagServer->ulBytes);

			AnderungFreigeben(TAB_BERECHTIGUNG);
			while(--sRecht >= 0) FelderLoschen(vstDSEinfugen[sRecht]); VMFrei(vstDSEinfugen);
		}

		AnderungFreigeben(stDSEinfugen_Benutzer);
		BSTSucheEnde(stDSEinfugen_Anmeldung);

		pRePagServer->NeueSendung();
		pRePagServer->Schreibe(stMaxFeld.vbWert, BY_ULONG);
	}
	else{ BSTSucheEnde(stDSEinfugen_Anmeldung); pRePagServer->ucInfo = 1; }
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COLoginServer::PasswortNeu(COProtokollServer* pRePagServer)
{
	STDSAndern stDSAndern; stDSAndern.ucTabelle = TAB_PASSWORT;
	BSTSucheAnfang(stDSAndern);
	if(!BSTSuche(stDSAndern, BST_PASSWORT_ULBENUTZER, &pRePagServer->ulBenutzer, pRePagServer->ucInfo)){
		FeldAndern(stDSAndern, SPL_PASSWORT_KSPASSWORT, pRePagServer);
		if(TabelleAndern(stDSAndern, pRePagServer->ucInfo)){
			BSTSucheEnde(stDSAndern); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "Passwortandern /Fehlerstelle 1", pRePagServer->ucInfo); return;
		}
		BSTSucheEnde(stDSAndern);
	}
	else{ BSTSucheEnde(stDSAndern); pRePagServer->ucInfo = DB_DATENFEHLER; FehlerEintrag(pBasisServer->asName, "Passwortandern /Fehlerstelle 2", pRePagServer->ucInfo); return; }
}