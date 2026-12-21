' Session 1 guard (skip Child Session / RDP sessions)
Function IsConsoleSession1()
    On Error Resume Next
    Dim wmi, procs, p, sid
    IsConsoleSession1 = True
    Set wmi = GetObject("winmgmts:\\.\root\cimv2")
    Set procs = wmi.ExecQuery("SELECT ProcessId, SessionId FROM Win32_Process WHERE Name='wscript.exe' OR Name='cscript.exe'")
    ' Check current session via WMI ExecQuery on self using parent or direct session check
    Dim shTmp, execObj, outStr
    Set shTmp = CreateObject("WScript.Shell")
    sid = -1
    ' Fast check via WMI: any wscript with our ScriptFullName
    For Each p In wmi.ExecQuery("SELECT SessionId, CommandLine FROM Win32_Process WHERE Name='wscript.exe'")
        If InStr(1, CStr(p.CommandLine), WScript.ScriptName, 1) > 0 Then
            sid = p.SessionId
            If sid > 1 Then
                IsConsoleSession1 = False
                Exit Function
            End If
        End If
    Next
End Function
If Not IsConsoleSession1() Then WScript.Quit 0

Set sh = CreateObject("WScript.Shell")
sh.Run """K:\FF-Windows-Bridge\tools\python-3.13.9-embed\pythonw.exe"" ""K:\AgentInfra\ff_sdk\repl_daemon.py""", 0, False
