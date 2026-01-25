#!/usr/bin/env -S bash --noprofile --norc
#
# Run the SQL Configuration Script
#
# The actual "script" is not here, this is just a wrapper for it.
# MySQL, MariaDB and others alike have their own "shell" to run their own configuration commands in.
# Please see general-confs/database.sql for the actual script used to configure your SQL database.
# 
case $(checklist "Which type of database are we patching?" "radiolist" "MySQL" "MariaDB" "PostgreSQL") in
	MySQL)
		mysql -u root < general-confs/sql.txt
	;;
	MariaDB)
		mariadb -u root -p < general-confs/sql.txt
	;;
	PostgreSQL)
		sudo -u postgres psql < general-confs/sql.txt
	;;
esac