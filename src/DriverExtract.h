#pragma once

#include "resource.h"
#include <BlackBone/src/3rd_Party/VersionApi.h>
#include <BlackBone/src/BlackBone/DriverControl/DriverControl.h>

// KKYUM.sys is a WHQL-signed BYOVD driver that replaces the test-signed
// BlackBoneDrv*.sys. It is embedded as resource IDR_KKYUM and extracted next
// to the executable so it can be loaded via NtLoadDriver without test signing.
class DriverExtract
{
public:
    static DriverExtract& Instance()
    {
        static DriverExtract inst;
        return inst;
    }

    /// <summary>
    /// Extracts the embedded KKYUM.sys driver from self
    /// </summary>
    void Extract()
    {
        const int resID = IDR_XHUNTER2;
        const wchar_t* filename = L"xhunter2.sys";

        HRSRC resInfo = FindResourceW( NULL, MAKEINTRESOURCEW( resID ), L"Driver" );
        if (resInfo)
        {
            HGLOBAL hRes = LoadResource( NULL, resInfo );
            PVOID pDriverData = LockResource( hRes );
            HANDLE hFile = CreateFileW(
                (blackbone::Utils::GetExeDirectory() + L"\\" + filename).c_str(),
                FILE_GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL
                );

            if (hFile != INVALID_HANDLE_VALUE)
            {
                DWORD bytes = 0;
                WriteFile( hFile, pDriverData, SizeofResource( NULL, resInfo ), &bytes, NULL );
                CloseHandle( hFile );
            }
        }
    }


    ~DriverExtract()
    {
        Cleanup();
    }

    /// <summary>
    /// Remove unpacked driver, if any
    /// </summary>
    void Cleanup()
    {
        DeleteFileW( (blackbone::Utils::GetExeDirectory() + L"\\xhunter2.sys").c_str() );
    }

private:
    DriverExtract() = default;
    DriverExtract( const DriverExtract& ) = default;
};
