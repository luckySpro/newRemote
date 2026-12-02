; rdesk Windows 桌面安装包（NSIS）
;   makensis -DVERSION=0.3.0 -DSRC=<含 rdesk-agent.exe、rdesk-desktop.exe 的目录，绝对路径> -DOUTFILE=<输出.exe，绝对路径> packaging/windows/rdesk.nsi
; makensis 默认切换到本脚本所在目录，图标按相对本目录的路径引用
; 按当前用户安装（不需要管理员权限）：%LOCALAPPDATA%\Programs\rdesk
; 开始菜单/桌面快捷方式指向 rdesk-desktop.exe（无黑色命令行窗口），打开后在浏览器里设置服务器。
Unicode true
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SRC
  !error "需要 -DSRC=<程序所在目录>"
!endif
!ifndef OUTFILE
  !define OUTFILE "rdesk-desktop-windows-x64-setup.exe"
!endif

!define APP "rdesk"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\rdesk"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Name "rdesk ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\rdesk"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
BrandingText "rdesk ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=2052 "ProductName" "rdesk"
VIAddVersionKey /LANG=2052 "FileDescription" "rdesk 远程管理客户端安装程序"
VIAddVersionKey /LANG=2052 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "LegalCopyright" "rdesk"

!include "MUI2.nsh"
!define MUI_ICON "../icons/rdesk.ico"
!define MUI_UNICON "../icons/rdesk.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\rdesk-desktop.exe"
!define MUI_FINISHPAGE_RUN_TEXT "立即打开 rdesk"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

; 结束从安装目录运行的 rdesk（升级/卸载时文件被占用）；按路径筛选，不影响 rdesk-agent install 安装的服务
!macro StopRunning
  nsExec::Exec `powershell -NoProfile -NonInteractive -Command "Get-Process rdesk-agent,rdesk-desktop -ErrorAction SilentlyContinue | Where-Object { $$_.Path -like '$INSTDIR\*' } | Stop-Process -Force"`
  Pop $0
  Sleep 500
!macroend

Section "rdesk" SecMain
  SectionIn RO
  !insertmacro StopRunning
  SetOutPath "$INSTDIR"
  File "${SRC}/rdesk-agent.exe"
  File "${SRC}/rdesk-desktop.exe"
  File "/oname=rdesk.ico" "../icons/rdesk.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\rdesk"
  CreateShortcut "$SMPROGRAMS\rdesk\rdesk.lnk" "$INSTDIR\rdesk-desktop.exe" "" "$INSTDIR\rdesk.ico"
  CreateShortcut "$SMPROGRAMS\rdesk\卸载 rdesk.lnk" "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\rdesk.lnk" "$INSTDIR\rdesk-desktop.exe" "" "$INSTDIR\rdesk.ico"

  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "rdesk"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "rdesk"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\rdesk.ico"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  !insertmacro StopRunning
  ; 开机自启项由程序在“服务器设置”里写入，卸载时一并删除；设置与设备身份（%LOCALAPPDATA%\rdesk）保留
  DeleteRegValue HKCU "${RUN_KEY}" "rdesk"
  Delete "$INSTDIR\rdesk-agent.exe"
  Delete "$INSTDIR\rdesk-desktop.exe"
  Delete "$INSTDIR\rdesk.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\rdesk\rdesk.lnk"
  Delete "$SMPROGRAMS\rdesk\卸载 rdesk.lnk"
  RMDir "$SMPROGRAMS\rdesk"
  Delete "$DESKTOP\rdesk.lnk"
  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
