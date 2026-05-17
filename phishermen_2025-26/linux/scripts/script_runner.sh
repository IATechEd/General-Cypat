#!/bin/bash

# Master Script Runner for Linux
# Runs all bash scripts in succession with error logging

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ERROR_LOG="$SCRIPT_DIR/script_errors.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color

# Clear previous error log
> "$ERROR_LOG"

# Initialize error log
echo "Script Execution Log - Started at $TIMESTAMP" >> "$ERROR_LOG"
echo "================================================================================" >> "$ERROR_LOG"

SUCCESS_COUNT=0
ERROR_COUNT=0

# Get current script name to exclude it
CURRENT_SCRIPT=$(basename "$0")

# Find all .sh scripts in main directory and services subdirectory, excluding this runner
SCRIPTS=$(find "$SCRIPT_DIR" -type f -name "*.sh" ! -name "$CURRENT_SCRIPT" | sort)

# Count total scripts
TOTAL_SCRIPTS=$(echo "$SCRIPTS" | wc -l)

echo ""
echo -e "${MAGENTA}================================================================================${NC}"
echo -e "${MAGENTA}Starting execution of $TOTAL_SCRIPTS scripts${NC}"
echo -e "${MAGENTA}================================================================================${NC}"

# Run each script
while IFS= read -r script_path; do
    script_name=$(basename "$script_path")
    relative_path=$(echo "$script_path" | sed "s|$SCRIPT_DIR/||")
    
    echo ""
    echo -e "${CYAN}================================================================================${NC}"
    echo -e "${YELLOW}EXECUTING: $relative_path${NC}"
    echo -e "${CYAN}================================================================================${NC}"
    echo ""
    
    if [ ! -f "$script_path" ]; then
        echo -e "${RED}ERROR: Script not found - $relative_path${NC}"
        echo "" >> "$ERROR_LOG"
        echo "ERROR: Script not found - $relative_path" >> "$ERROR_LOG"
        ((ERROR_COUNT++))
        continue
    fi
    
    if [ ! -x "$script_path" ]; then
        echo -e "${RED}ERROR: Script not executable - $relative_path${NC}"
        echo "" >> "$ERROR_LOG"
        echo "ERROR: Script not executable - $relative_path" >> "$ERROR_LOG"
        ((ERROR_COUNT++))
        continue
    fi
    
    # Execute script and capture timing
    START_TIME=$(date +%s)
    
    # Run script interactively (allows user input)
    # Redirect stderr to a temp file to capture errors while keeping stdout/stdin interactive
    TEMP_ERROR_FILE=$(mktemp)
    "$script_path" 2> >(tee "$TEMP_ERROR_FILE" >&2)
    EXIT_CODE=$?
    ERROR_OUTPUT=$(cat "$TEMP_ERROR_FILE")
    rm -f "$TEMP_ERROR_FILE"
    
    END_TIME=$(date +%s)
    DURATION=$((END_TIME - START_TIME))
    
    if [ $EXIT_CODE -eq 0 ]; then
        echo ""
        echo -e "${GREEN}[COMPLETED: $relative_path in ${DURATION}s]${NC}"
        ((SUCCESS_COUNT++))
    else
        echo ""
        echo -e "${RED}[ERROR IN: $relative_path]${NC}"
        echo -e "${RED}Exit Code: $EXIT_CODE${NC}"
        
        # Log to error file
        echo "" >> "$ERROR_LOG"
        echo "================================================================================" >> "$ERROR_LOG"
        echo "SCRIPT: $relative_path" >> "$ERROR_LOG"
        echo "TIME: $(date '+%Y-%m-%d %H:%M:%S')" >> "$ERROR_LOG"
        echo "EXIT CODE: $EXIT_CODE" >> "$ERROR_LOG"
        echo "ERROR OUTPUT:" >> "$ERROR_LOG"
        echo "$ERROR_OUTPUT" >> "$ERROR_LOG"
        echo "================================================================================" >> "$ERROR_LOG"
        
        ((ERROR_COUNT++))
    fi
    
done <<< "$SCRIPTS"

# Final summary
echo ""
echo -e "${MAGENTA}================================================================================${NC}"
echo -e "${MAGENTA}EXECUTION SUMMARY${NC}"
echo -e "${MAGENTA}================================================================================${NC}"
echo -e "Total Scripts: $TOTAL_SCRIPTS"
echo -e "${GREEN}Successful: $SUCCESS_COUNT${NC}"
echo -e "${RED}Failed: $ERROR_COUNT${NC}"
echo -e "${YELLOW}Error Log: $ERROR_LOG${NC}"
echo -e "${MAGENTA}================================================================================${NC}"

# Append summary to error log
echo "" >> "$ERROR_LOG"
echo "================================================================================" >> "$ERROR_LOG"
echo "EXECUTION SUMMARY" >> "$ERROR_LOG"
echo "Completed at: $(date '+%Y-%m-%d %H:%M:%S')" >> "$ERROR_LOG"
echo "Total Scripts: $TOTAL_SCRIPTS" >> "$ERROR_LOG"
echo "Successful: $SUCCESS_COUNT" >> "$ERROR_LOG"
echo "Failed: $ERROR_COUNT" >> "$ERROR_LOG"
echo "================================================================================" >> "$ERROR_LOG"
