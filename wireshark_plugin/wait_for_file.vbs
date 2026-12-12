Option Explicit
' Wait until the response file exists, or until the timeout expires.
' Usage: wscript //nologo wait_for_file.vbs "<path>" <timeout_seconds>

Dim path, timeout, started, fso
If WScript.Arguments.Count < 1 Then
    WScript.Quit 2
End If

path = WScript.Arguments(0)
timeout = 420
If WScript.Arguments.Count >= 2 Then
    If IsNumeric(WScript.Arguments(1)) Then
        timeout = CLng(WScript.Arguments(1))
    End If
End If

Set fso = CreateObject("Scripting.FileSystemObject")
started = Now

Do
    If fso.FileExists(path) Then
        WScript.Quit 0
    End If
    If DateDiff("s", started, Now) > timeout Then
        WScript.Quit 1
    End If
    WScript.Sleep 200
Loop
