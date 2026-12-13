on run
	set clientName to "@CLIENT_NAME@"
	set clientCommand to "@CLIENT_COMMAND@"
	set folderPath to do shell script "/usr/bin/dirname " & quoted form of (POSIX path of (path to me))
	set helper to folderPath & "/install.sh"
	set heading to "Install Popcorn in " & clientName & "?"
	activate
	display dialog "Add the local Popcorn plugin and its AWS guardrail tools to " & clientName & ". No AWS connection or project changes." & return & return & "Keep this folder in place for updates." & return & folderPath with title heading buttons {"Cancel", "Install"} default button "Install" cancel button "Cancel"
	try
		do shell script "/usr/bin/printf 'yes\\n' | /bin/sh " & quoted form of helper & " " & quoted form of clientCommand
	on error problem
		display dialog problem with title "Popcorn installation needs attention" buttons {"Close"} default button "Close" with icon caution
		return
	end try
	set starter to "Show me a Popcorn demo without AWS."
	set action to display dialog "Start a new local conversation in " & clientName & " and ask" & return & return & starter with title "Popcorn is ready" buttons {"Done", "Copy first prompt"} default button "Copy first prompt"
	if button returned of action is "Copy first prompt" then set the clipboard to starter
end run
