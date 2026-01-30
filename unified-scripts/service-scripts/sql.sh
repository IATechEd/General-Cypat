#!/usr/bin/env -S /usr/bin/bash --noprofile --norc
#
# Run the SQL Configuration Script
#
# The actual "script" is not here, this is just a wrapper for it.
# MySQL, MariaDB and others alike have their own "shell" to run their own configuration commands in.
# Please see general-confs/database.sql for the actual script used to configure your SQL database.
# 





#
# Environment Setup
#
# Source alias-masking functions for security & convenience
. .allrc





#
# Script Redirect
#
case $(checklist "Which type of database are we patching?" "radiolist" "MySQL" "MariaDB" "PostgreSQL") in
	MySQL)
		mysql_secure_installation
		mysql -u root < general-confs/sql.txt
	;;
	MariaDB)
		mysql_secure_installation
		mariadb -u root -p < general-confs/sql.txt
	;;
	PostgreSQL)
		# Postgre has no default password to crack, listens locally by default, etc; and has no securing script.
		sudo -u postgres psql < general-confs/sql.txt
	;;
esac