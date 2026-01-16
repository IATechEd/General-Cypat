# Formatting of scripts
## Section headers
Break up and categorize parts of a script into categories, see below for examples
```bash
#
# File Integrity & Permission Checks
#
if cmd1; then
	cmd2
else
	cmd3
fi
echo 'Lorem, ipsum!'





#
# File Integrity & Permission Checks
#
abc && def && xyz --args "really.long.argument.showcase.here.hi"\
	--args2 "maybe wrap it after it gets too long; make sure to add another layer of indentation"
echo 'Another example line.'





#
# 5 Empty Newlines Between Each Section, Please!
#
echo "...and don't forget to put the section title in (Title Case)"





#
# 1 Empty Comment Between and the Command (Except Between the Header and the First Line)
#
# This comment belongs to the command below
echo ':3'
#
# Get it yet?
echo 'Like that!'
#
# Helps clarify whether comments are for the line below or above, anyway...
echo "
	I do beg you to please use actual tabs to indent your scripts-
	instead of using 4-space indents; just so individual people can decide if they want it to visually be 4-space, 3-space, 2-space, wtv.
	Don't be afraid to indent the text inside echo like this, there's an echo wrapper to trim excess whitespace :D
	.
	Although might be an issue if you want an empty newline to space things, sorry.
"





#
# Functions
#
function areYouDefiningAVariableOrFunction() {
	local msg="Please use camelCase."
	echo "
		$msg
		And remember to always quote variables to prevent unintentional globbing
		I recommend using shellCheck, personally.
		I legit can't get shfmt to work with these formatting standards so don't use it
		oh yeah, you should be using 'local' to define variables that only need to be used inside a function
		speaking of functions
		define a function with the 'function' keyword to make it clearer.
	"
}
```