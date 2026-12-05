#include "MainDlg.h"
#include "DriverExtract.h"

#include <algorithm>

/// <summary>
/// Load configuration from file
/// </summary>
/// <returns>Error code</returns>
DWORD MainDlg::LoadConfig( const std::wstring& path /*= L""*/ )
{
    auto& cfg = _profileMgr.config();
    if (_profileMgr.Load( path ))
    {
        // Image
        for (auto& path : cfg.images)
        {
            const bool enabled = std::none_of(
                cfg.disabledImages.begin(), cfg.disabledImages.end(),
                [&path]( const std::wstring& disabled ) { return _wcsicmp( disabled.c_str(), path.c_str() ) == 0; } );

            LoadImageFile( path, enabled );
        }

        // Process
        if (!cfg.procName.empty())
        {
            if (cfg.processMode != Existing)
            {
                SetActiveProcess( 0, cfg.procName );
            }
            else
            {
                _restoreName = blackbone::Utils::StripPath( cfg.procName );

                std::vector<DWORD> pidList = blackbone::Process::EnumByName( cfg.procName );
                if (pidList.empty() && _restoreName != cfg.procName)
                    pidList = blackbone::Process::EnumByName( _restoreName );

                if (!pidList.empty())
                {
                    cfg.pid = pidList.front();

                    auto idx = _procList.Add( _restoreName + L" (" + std::to_wstring( pidList.front() ) + L")", pidList.front() );
                    _procList.selection( idx );

                    SetActiveProcess( pidList.front(), cfg.procName );
                }
            }
        }

        // Process mode
        _exProc.checked( false );
        _gamesProc.checked( false );
        _recentProc.checked( false );
        _newProc.checked( false );
        _autoProc.checked( false );
        switch (cfg.processMode)
        {
            case Existing:
            {
                // Existing has three sub-modes; restore the last used one
                switch (AppSettings::Instance().pickerMode)
                {
                    case PickerMode::Games:  _gamesProc.checked( true );  break;
                    case PickerMode::Recent: _recentProc.checked( true ); break;
                    default:                 _exProc.checked( true );     break;
                }
                break;
            }
            case NewProcess:
                _newProc.checked( true );
                break;
            case ManualLaunch:
                _autoProc.checked( true );
                break;
        }

        // Always load the KKYUM backend (signed BYOVD)
        DriverExtract::Instance().Extract();
        if (!NT_SUCCESS( blackbone::Driver().EnsureLoaded() ))
        {
            DriverExtract::Instance().Cleanup();
        }

        // Update profile name
        if (!_defConfig.empty())
            _status.SetText( 0, blackbone::Utils::StripPath( _defConfig ) );
    }
    // Default settings
    else
    {
        switch (AppSettings::Instance().pickerMode)
        {
            case PickerMode::Games:  _gamesProc.checked( true );  break;
            case PickerMode::Recent: _recentProc.checked( true ); break;
            default:                 _exProc.checked( true );     break;
        }
    }

    UpdateInterface();
    return ERROR_SUCCESS;
}


/// <summary>
/// Save Configuration.
/// </summary>
/// <returns>Error code</returns>
DWORD MainDlg::SaveConfig( const std::wstring& path /*= L""*/ )
{
    auto& cfg = _profileMgr.config();

    // "Existing" targets are remembered by image name; launch modes keep the
    // full path because they have to start the process themselves.
    cfg.procName = _newProc.checked() || _autoProc.checked() ? _processPath : blackbone::Utils::StripPath( _processPath );
    cfg.images.clear();
    cfg.disabledImages.clear();
    for (size_t i = 0; i < _images.size(); i++)
    {
        cfg.images.emplace_back( _images[i]->path() );

        if (i >= _imageEnabled.size() || !_imageEnabled[i])
            cfg.disabledImages.emplace_back( _images[i]->path() );
    }

    cfg.processMode = _newProc.checked() ? NewProcess : (_autoProc.checked() ? ManualLaunch : Existing);

    _profileMgr.Save( path );
    return ERROR_SUCCESS;
}

/// <summary>
/// Enumerate processes and refresh the picker
/// </summary>
/// <returns>Error code</returns>
DWORD MainDlg::FillProcessList()
{
    const DWORD previousPid = SelectedPid();

    _catalog.Refresh();
    RebuildProcessList( previousPid, true );

    return ERROR_SUCCESS;
}

/// <summary>
/// Refresh the picker in place, keeping an open drop-down open.
///
/// Only the entries that actually appeared or disappeared are inserted or
/// removed, and the highlighted PID is restored afterwards. This lets the
/// list follow process starts/exits while the user is browsing it, without
/// requiring a Type change, F5 or closing/reopening the drop-down.
/// </summary>
void MainDlg::RefreshProcessListLive()
{
    if (_rebuilding)
        return;

    // Launch modes show an explicitly selected executable, not the live list
    if (_newProc.checked() || _autoProc.checked())
    {
        UpdateInterface();
        return;
    }

    _catalog.Refresh();

    proc::QueryOptions options;
    options.mode = CurrentPickerMode();
    options.filter = _filterText;

    const std::vector<proc::Entry> next = _catalog.Query( options );

    // Preserve the highlighted entry across the update
    const int oldSel = ComboBox_GetCurSel( _procList.hwnd() );
    const DWORD oldPid = oldSel >= 0
        ? static_cast<DWORD>( ComboBox_GetItemData( _procList.hwnd(), oldSel ) )
        : 0;
    const std::wstring editText = _procList.selectedText();

    _rebuilding = true;
    _suppressFilter = true;

    // Drop entries that are gone (walk backwards so indices stay valid)
    for (int i = static_cast<int>( _visible.size() ) - 1; i >= 0; i--)
    {
        const DWORD pid = _visible[i].pid;
        const bool keep = std::any_of( next.begin(), next.end(),
            [pid]( const proc::Entry& entry ) { return entry.pid == pid; } );

        if (!keep)
        {
            ComboBox_DeleteString( _procList.hwnd(), i );
            _visible.erase( _visible.begin() + i );
        }
    }

    // Merge the new ordering/contents in place
    for (int i = 0; i < static_cast<int>( next.size() ); i++)
    {
        const DWORD pid = next[i].pid;
        const std::wstring text = proc::Catalog::DisplayText( next[i] );

        int current = -1;
        for (int j = i; j < static_cast<int>( _visible.size() ); j++)
        {
            if (_visible[j].pid == pid)
            {
                current = j;
                break;
            }
        }

        if (current == i)
        {
            if (proc::Catalog::DisplayText( _visible[i] ) != text)
            {
                ComboBox_DeleteString( _procList.hwnd(), i );
                ComboBox_InsertString( _procList.hwnd(), i, text.c_str() );
                ComboBox_SetItemData( _procList.hwnd(), i, static_cast<int>( pid ) );
            }

            _visible[i] = next[i];
            continue;
        }

        if (current > i)
        {
            ComboBox_DeleteString( _procList.hwnd(), current );
            _visible.erase( _visible.begin() + current );
        }

        ComboBox_InsertString( _procList.hwnd(), i, text.c_str() );
        ComboBox_SetItemData( _procList.hwnd(), i, static_cast<int>( pid ) );
        _visible.insert( _visible.begin() + i, next[i] );
    }

    // Restore the previously highlighted entry
    const int newSel = oldPid != 0 ? proc::Catalog::FindPid( _visible, oldPid ) : -1;
    if (newSel >= 0)
    {
        ComboBox_SetCurSel( _procList.hwnd(), newSel );

        const auto& selected = _visible[newSel];
        _processPath = selected.path.empty() ? selected.name : selected.path;
    }
    else if (!_filterText.empty())
    {
        ComboBox_SetCurSel( _procList.hwnd(), -1 );
        _procList.selectedText( _filterText );
    }
    else if (!editText.empty())
    {
        // Keep whatever text the edit box showed (filter is empty here)
        _procList.selectedText( editText );
    }

    _rebuilding = false;
    _suppressFilter = false;

    UpdateInterface();
}

/// <summary>
/// Rebuild combo contents from the cached process catalog
/// </summary>
void MainDlg::RebuildProcessList( DWORD keepPid, bool allowRestore )
{
    if (_rebuilding)
        return;

    // Launch modes keep the explicitly selected executable in the combo
    if (_newProc.checked() || _autoProc.checked())
    {
        UpdateInterface();
        return;
    }

    _rebuilding = true;
    _suppressFilter = true;

    const auto& settings = AppSettings::Instance();
    const std::wstring savedText = _procList.selectedText();

    proc::QueryOptions options;
    options.mode = CurrentPickerMode();
    options.filter = _filterText;

    _visible = _catalog.Query( options );

    _procList.reset();
    for (auto& entry : _visible)
        _procList.Add( proc::Catalog::DisplayText( entry ), static_cast<int>( entry.pid ) );

    // Keep the current selection when possible
    int index = keepPid != 0 ? proc::Catalog::FindPid( _visible, keepPid ) : -1;

    // Restore a target loaded from a profile (by image name)
    if (index < 0 && allowRestore && !_restoreName.empty())
    {
        for (size_t i = 0; i < _visible.size(); i++)
        {
            if (_wcsicmp( _visible[i].name.c_str(), _restoreName.c_str() ) == 0)
            {
                index = static_cast<int>( i );
                break;
            }
        }
    }

    // Restore the most recent running target
    if (index < 0 && allowRestore && _restoreName.empty() && settings.autoSelectRecent)
        index = proc::Catalog::FindRecent( _visible, settings );

    if (index >= 0)
    {
        ComboBox_SetCurSel( _procList.hwnd(), index );

        const auto& selected = _visible[index];
        _processPath = selected.path.empty() ? selected.name : selected.path;
    }
    else
    {
        ComboBox_SetCurSel( _procList.hwnd(), -1 );
    }

    // Restore the edit text (typing filter or previously displayed selection)
    std::wstring hint;
    if (!_filterText.empty())
    {
        _procList.selectedText( _filterText );
    }
    else if (index < 0)
    {
        _procList.selectedText( savedText );

        if (_visible.empty())
        {
            if (!_restoreName.empty())
                hint = _restoreName;
            else if (options.mode == PickerMode::Recent)
                hint = L"recent target not running";
            else if (options.mode == PickerMode::Games)
                hint = L"no game processes (switch Type or press F5)";
        }
    }

    if (!hint.empty())
        _procList.selectedText( hint );

    _rebuilding = false;
    _suppressFilter = false;

    UpdateInterface();
}

/// <summary>
/// Set current process
/// </summary>
/// <param name="pid">Target PID</param>
/// <param name="path">Process path.</param>
/// <returns>Error code</returns>
DWORD MainDlg::SetActiveProcess( DWORD pid, const std::wstring& path )
{
    _processPath = path;
    if (pid == 0)
    {
        // Update process list
        _filterText.clear();
        _procList.reset();

        if (!path.empty())
        {
            _procList.Add( blackbone::Utils::StripPath( path ), 0 );
            _procList.selection( 0 );
        }
    }

    return ERROR_SUCCESS;
}

/// <summary>
/// Async inject routine
/// </summary>
void MainDlg::Inject()
{
    _inject.disable();

    InjectContext context;
    auto& cfg = _profileMgr.config();
    NTSTATUS status = STATUS_SUCCESS;

    // Fill in context
    context.cfg = cfg;
    context.pid = _procList.selection() >= 0 ? _procList.itemData( _procList.selection() ) : cfg.pid;
    context.procPath = _processPath;
    context.skippedCount = 0;
    context.procList.clear();
    context.procDiff.clear();

    // Only inject images that are still checked in the list
    context.images.clear();
    context.cfg.images.clear();
    for (size_t i = 0; i < _images.size(); i++)
    {
        if (i < _imageEnabled.size() && !_imageEnabled[i])
            continue;

        context.images.emplace_back( _images[i] );
        context.cfg.images.emplace_back( _images[i]->path() );
    }

    _status.SetText( 2, L"Injecting..." );

    // Show wait dialog
    if (context.cfg.processMode == ManualLaunch)
    {
        DlgWait dlgWait( _core, context );
        dlgWait.RunModal( _hwnd );
        status = dlgWait.status();
    }
    else
    {
        status = _core.InjectMultiple( &context );
    }

    // Close after successful injection
    if (cfg.close && NT_SUCCESS( status ))
    {
        SaveConfig();
        CloseDialog();
        return;
    }

    _inject.enable();

    if (NT_SUCCESS( status ) && !context.injectionIds.empty())
    {
        std::wstring handles;
        for (auto& id : context.injectionIds)
        {
            if (!handles.empty())
                handles += L", ";

            handles += L"#" + id;
        }

        _status.SetText( 2, L"Injected " + handles );
    }
    else
    {
        _status.SetText( 2, L"Idle" );
    }

    UpdateInterface();
}

/// <summary>
/// Update interface controls
/// </summary>
/// <returns>Error code</returns>
DWORD MainDlg::UpdateInterface( )
{
    const bool attachMode = !_newProc.checked() && !_autoProc.checked();

    // Reset controls state
    if (attachMode)
    {
        _procList.enable();
        _selectProc.disable();
    }
    else
    {
        _procList.disable();
        _selectProc.enable();
    }

    if (_profileMgr.config().injectMode == Kernel_DriverMap)
    {
        _exProc.disable();
        _gamesProc.disable();
        _recentProc.disable();
        _newProc.disable();
        _autoProc.disable();
        _procList.disable();
        _selectProc.disable();
    }
    else
    {
        _exProc.enable();
        _gamesProc.enable();
        _recentProc.enable();
        _newProc.enable();
        _autoProc.enable();
    }

    // Disable inject button if no images are checked or no process selected
    const bool hasTarget = attachMode ? SelectedPid() != 0 : !_processPath.empty();
    if (!HasEnabledImages() || _procList.selection() == -1 || !hasTarget)
        _inject.disable();
    else
        _inject.enable();

    // Eject is available when the selected process has tracked loaded handles
    bool canEject = false;
    if (attachMode && SelectedPid() != 0)
    {
        for (auto& record : InjectionRegistry::Instance().ForPid( SelectedPid() ))
        {
            if (record.state == static_cast<int>( InjectionState::Loaded ))
            {
                canEject = true;
                break;
            }
        }
    }

    if (canEject)
        _eject.enable();
    else
        _eject.disable();

    return ERROR_SUCCESS;
}

/// <summary>
/// Invoke Open/Save file dialog
/// </summary>
/// <param name="filter">File filter</param>
/// <param name="defIndex">Default filter index</param>
/// <param name="selectedPath">Target file path</param>
/// <param name="bSave">true to Save file, false to open</param>
/// <param name="defExt">Default file extension for file save</param>
/// <returns>true on success, false if operation was canceled by user</returns>
bool MainDlg::OpenSaveDialog( 
    const wchar_t* filter, 
    int defIndex, 
    std::wstring& selectedPath,
    bool bSave /*= false*/, 
    const std::wstring& defExt /*= L""*/
    )
{
    OPENFILENAMEW ofn = { 0 };
    wchar_t path[MAX_PATH] = { 0 };

    ofn.lStructSize = sizeof( ofn );
    ofn.hwndOwner = NULL;
    ofn.lpstrFile = path;
    ofn.lpstrFile[0] = '\0';
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = filter;
    ofn.nFilterIndex = defIndex;
    ofn.lpstrFileTitle = NULL;
    ofn.nMaxFileTitle = 0;
    ofn.lpstrInitialDir = NULL;
    if (!bSave)
    {
        ofn.Flags = OFN_PATHMUSTEXIST;
    }
    else
    {
        ofn.Flags = OFN_OVERWRITEPROMPT;
        ofn.lpstrDefExt = defExt.c_str();
    }

    auto res = bSave ? GetSaveFileNameW( &ofn ) : GetOpenFileNameW( &ofn );
    if (res)
        selectedPath = path;

    return res != FALSE;
}

/// <summary>
/// Load selected image and do some validation
/// </summary>
/// <param name="path">Full qualified image path</param>
/// <returns>Error code </returns>
DWORD MainDlg::LoadImageFile( const std::wstring& path, bool enabled /*= true*/ )
{
    std::shared_ptr<blackbone::pe::PEImage> img( new blackbone::pe::PEImage );
    blackbone::pe::vecExports exports;

    // Check if image is already in the list
    if (std::find_if( _images.begin(), _images.end(),
        [&path]( std::shared_ptr<blackbone::pe::PEImage>& img ) { return path == img->path(); } ) != _images.end())
    {
        Message::ShowInfo( _hwnd, L"Image '" + path + L"' is already in the list" );
        return ERROR_ALREADY_EXISTS;
    }

    // Check if image is a PE file
    if (!NT_SUCCESS( img->Load( path ) ))
    {
        std::wstring errstr = std::wstring( L"File \"" ) + path + L"\" is not a valid PE image";
        Message::ShowError( _hwnd, errstr.c_str() );

        img->Release();
        return ERROR_INVALID_IMAGE_HASH;
    }

    // In case of pure IL, list all methods
    if (img->pureIL() && img->net().Init( path ))
    {
        blackbone::ImageNET::mapMethodRVA methods;
        img->net().Parse( &methods );

        for (auto& entry : methods)
        {
            std::wstring name = entry.first.first + L"." + entry.first.second;
            exports.push_back( blackbone::pe::ExportData( blackbone::Utils::WstringToAnsi( name ), 0 ) );
        }
    }
    // Simple exports otherwise
    else
        img->GetExports( exports );

    
    // Add to internal lists
    AddToModuleList( img, enabled );
    _exports.emplace_back( exports );

    if (_hwnd)
        UpdateInterface();

    img->Release( true );
    return ERROR_SUCCESS;
}

/// <summary>
/// Add module to module list
/// </summary>
/// <param name="path">Loaded image</param>
/// <param name="enabled">Whether the image starts checked for injection</param>
void MainDlg::AddToModuleList( std::shared_ptr<blackbone::pe::PEImage>& img, bool enabled /*= true*/ )
{
    wchar_t* platfom = nullptr;

    // Module platform
    if (img->mType() == blackbone::mt_mod32)
        platfom = L"32 bit";
    else if (img->mType() == blackbone::mt_mod64)
        platfom = L"64 bit";
    else
        platfom = L"Unknown";

    _images.emplace_back( img );
    _imageEnabled.emplace_back( enabled );

    const int index = _modules.AddItem( blackbone::Utils::StripPath( img->path() ), 0, { platfom } );
    if (index >= 0)
        _modules.checked( index, enabled );
}

/// <summary>
/// True if at least one registered image is checked for injection
/// </summary>
bool MainDlg::HasEnabledImages() const
{
    for (size_t i = 0; i < _images.size(); i++)
    {
        if (i >= _imageEnabled.size() || _imageEnabled[i])
            return true;
    }

    return false;
}
