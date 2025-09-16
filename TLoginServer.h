/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: TLoginServer.h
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
//---------------------------------------------------------------------------
DWORD WINAPI thLoginSitzGultig(void* pvParam);
//---------------------------------------------------------------------------
typedef struct STTHProtokollAnmeldung
{
 bool bEnde;
 HANDLE hThread;
 BIT128 bit128Sitzung;
} STTHProtokollAnmeldung;
//#define BY_STTHPROTOKOLLANMELDUNG 12
DWORD WINAPI thProtokollAnmeldung(void* pvParam);
//---------------------------------------------------------------------------
typedef struct STTHProtokollAbmeldung
{
 HANDLE hThread;
 BIT128 bit128Sitzung;
 unsigned long ulBenutzer;
 unsigned char ucProgramm;
 bool bEnde;
} STTHProtokollAbmeldung;
//#define BY_STTHPROTOKOLLABMELDUNG 20
DWORD WINAPI thProtokollAbmeldung(void* pvParam);
//---------------------------------------------------------------------------
typedef struct STTHExterneAbmeldung
{
 bool bEnde;
 HANDLE hThread;
 BIT128 bit128Sitzung;
 unsigned long ulBenutzer;
 unsigned char ucProgramm;
} STTHExterneAbmeldung;
//#define BY_STTHEXTERNEABMELDUNG 20
DWORD WINAPI thExterneAbmeldung(void* pvParam);
//---------------------------------------------------------------------------