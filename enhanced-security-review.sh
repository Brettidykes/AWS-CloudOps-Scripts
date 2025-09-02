#!/bin/bash

# Enhanced CloudTrail Security Review Script - Full Export Version

# Output file
OUTPUT_FILE="cloudtrail_security_report_$(date +%Y%m%d_%H%M%S).txt"

# Function to log both to console and file
log_output() {
    echo "$1" | tee -a "$OUTPUT_FILE"
}

# Detect current region
CURRENT_REGION=$(aws configure get region 2>/dev/null)
if [ -z "$CURRENT_REGION" ]; then
    if [ -n "$AWS_DEFAULT_REGION" ]; then
        CURRENT_REGION="$AWS_DEFAULT_REGION"
    else
        # Try to get any available region
        CURRENT_REGION=$(aws ec2 describe-regions --query 'Regions[0].RegionName' --output text 2>/dev/null)
        if [ -z "$CURRENT_REGION" ] || [ "$CURRENT_REGION" = "None" ]; then
            echo "ERROR: Cannot determine AWS region. Please set:"
            echo "  aws configure set region YOUR_REGION"
            exit 1
        fi
    fi
fi

export AWS_DEFAULT_REGION="$CURRENT_REGION"

# Initialize output file
cat > "$OUTPUT_FILE" << EOF
========================================
CLOUDTRAIL SECURITY REVIEW - DETAILED REPORT
Account: $(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo 'Unknown')
Region: $CURRENT_REGION
Generated: $(date)
Period: Last 30 days
========================================

EOF

log_output "========================================"
log_output "CLOUDTRAIL SECURITY REVIEW"
log_output "Account: $(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo 'Unknown')"
log_output "Region: $CURRENT_REGION"
log_output "Generated: $(date)"
log_output "Period: Last 30 days"
log_output "========================================"
log_output ""

# Function to get start time
get_start_time() {
    local days_ago="$1"
    if date -d "1 day ago" >/dev/null 2>&1; then
        date -d "$days_ago days ago" --iso-8601
    else
        date -v-${days_ago}d +%Y-%m-%dT%H:%M:%S
    fi
}

# Enhanced function to check events with full details
check_events_detailed() {
    local event_name="$1"
    local username="$2"
    local description="$3"
    local days="${4:-30}"
    local region="${5:-$CURRENT_REGION}"
    
    log_output "Checking: $description"
    
    local start_time=$(get_start_time "$days")
    local EVENTS
    
    if [ -n "$username" ]; then
        EVENTS=$(aws cloudtrail lookup-events \
            --region "$region" \
            --lookup-attributes AttributeKey=Username,AttributeValue="$username" \
            --start-time "$start_time" \
            --max-items 1000 \
            --query 'Events' --output json 2>/dev/null)
    else
        EVENTS=$(aws cloudtrail lookup-events \
            --region "$region" \
            --lookup-attributes AttributeKey=EventName,AttributeValue="$event_name" \
            --start-time "$start_time" \
            --max-items 1000 \
            --query 'Events' --output json 2>/dev/null)
    fi
    
    if [ $? -ne 0 ] || [ -z "$EVENTS" ] || [ "$EVENTS" = "null" ] || [ "$EVENTS" = "[]" ]; then
        log_output "  OK: No events found"
    else
        local COUNT=$(echo "$EVENTS" | jq -r 'length' 2>/dev/null || echo "0")
        
        if [ "$COUNT" -gt 0 ]; then
            log_output "  WARNING: FOUND $COUNT EVENTS - REVIEW REQUIRED"
            log_output ""
            
            # Write detailed information to file
            echo "DETAILED EVENT BREAKDOWN:" >> "$OUTPUT_FILE"
            echo "=========================" >> "$OUTPUT_FILE"
            
            echo "$EVENTS" | jq -r '.[] | 
                "Event Time: " + (.EventTime // "N/A") +
                "\nEvent Name: " + (.EventName // "N/A") +
                "\nUser Name: " + (.Username // "N/A") +
                "\nSource IP: " + (.SourceIPAddress // "Internal") +
                "\nUser Agent: " + (.UserIdentity.type // "N/A") +
                "\nEvent Source: " + (.EventSource // "N/A") +
                "\nAWS Region: " + (.AwsRegion // "N/A") +
                "\nResources: " + (if .Resources then (.Resources | map(.ResourceName // .ResourceType) | join(", ")) else "N/A" end) +
                "\nError Code: " + (.ErrorCode // "None") +
                "\nError Message: " + (.ErrorMessage // "None") +
                "\nRequest ID: " + (.CloudTrailEvent | fromjson | .requestID // "N/A") +
                "\nFull Event Details:\n" + .CloudTrailEvent +
                "\n" + ("=" * 80) + "\n"' 2>/dev/null >> "$OUTPUT_FILE"
            
            # Show summary on console
            echo "$EVENTS" | jq -r '.[] | "    \(.EventTime) | \(.Username // "N/A") | \(.SourceIPAddress // "Internal") | \(.EventName)"' 2>/dev/null | while read line; do
                log_output "$line"
            done
        else
            log_output "  OK: No events found"
        fi
    fi
    log_output ""
    sleep 0.5
}

# Check prerequisites
if ! command -v aws >/dev/null 2>&1; then
    echo "ERROR: AWS CLI not found"
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "ERROR: jq not found"  
    exit 1
fi

log_output "CRITICAL SECURITY CHECKS:"
log_output "================================"

# Root account usage with full details
check_events_detailed "" "root" "ROOT ACCOUNT USAGE (Critical)" 30

# Enhanced failed logins check
log_output "Checking: Failed Login Attempts (Detailed)"
LOGIN_EVENTS=$(aws cloudtrail lookup-events \
    --region "$CURRENT_REGION" \
    --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin \
    --start-time $(get_start_time 7) \
    --max-items 1000 \
    --query 'Events' --output json 2>/dev/null)

if [ $? -eq 0 ] && [ -n "$LOGIN_EVENTS" ] && [ "$LOGIN_EVENTS" != "null" ] && [ "$LOGIN_EVENTS" != "[]" ]; then
    FAILED=$(echo "$LOGIN_EVENTS" | jq '[.[] | select(.CloudTrailEvent | contains("SigninFailure"))]' 2>/dev/null)
    FAILED_COUNT=$(echo "$FAILED" | jq -r 'length' 2>/dev/null || echo "0")
    
    if [ "$FAILED_COUNT" -gt 0 ]; then
        log_output "  CRITICAL: FOUND $FAILED_COUNT FAILED LOGIN ATTEMPTS"
        
        echo "FAILED LOGIN DETAILS:" >> "$OUTPUT_FILE"
        echo "===================" >> "$OUTPUT_FILE"
        echo "$FAILED" | jq -r '.[] | 
            "Failed Login Event:\n" +
            "Time: " + (.EventTime // "N/A") +
            "\nSource IP: " + (.SourceIPAddress // "Unknown") +
            "\nUser Agent: " + (.CloudTrailEvent | fromjson | .userAgent // "N/A") +
            "\nMFA Used: " + (.CloudTrailEvent | fromjson | .responseElements.ConsoleLogin // "N/A") +
            "\nFull Details: " + .CloudTrailEvent +
            "\n" + ("=" * 50) + "\n"' 2>/dev/null >> "$OUTPUT_FILE"
        
        echo "$FAILED" | jq -r '.[] | "    \(.EventTime) | Failed login from \(.SourceIPAddress // "Unknown IP")"' 2>/dev/null | while read line; do
            log_output "$line"
        done
    else
        log_output "  OK: No failed logins detected"
    fi
else
    log_output "  OK: No login events found"
fi
log_output ""

log_output "IDENTITY MANAGEMENT:"
log_output "================================"

check_events_detailed "CreateUser" "" "New User Creation" 30
check_events_detailed "DeleteUser" "" "User Deletions" 30  
check_events_detailed "CreateRole" "" "New Role Creation" 7
check_events_detailed "AttachUserPolicy" "" "Policy Attachments to Users" 7
check_events_detailed "AttachRolePolicy" "" "Policy Attachments to Roles" 7

log_output "RESOURCE MANAGEMENT:"
log_output "================================"

check_events_detailed "TerminateInstances" "" "EC2 Instance Terminations" 7
check_events_detailed "DeleteDBInstance" "" "RDS Database Deletions" 30
check_events_detailed "DeleteBucket" "" "S3 Bucket Deletions" 30
check_events_detailed "RunInstances" "" "EC2 Instance Launches" 7

log_output "SECURITY MONITORING:"
log_output "================================"

check_events_detailed "AuthorizeSecurityGroupIngress" "" "Security Group Changes" 7
check_events_detailed "StopLogging" "" "CloudTrail Logging Disabled" 30
check_events_detailed "DeleteTrail" "" "CloudTrail Deletions" 30

log_output "========================================"
log_output "SECURITY REVIEW COMPLETE"
log_output ""
log_output "ACTION ITEMS:"
log_output "1. Investigate any CRITICAL or WARNING findings"
log_output "2. Verify legitimate business activities"
log_output "3. Review auto-scaling terminations for expected behavior"
log_output "4. Check detailed event logs in: $OUTPUT_FILE"
log_output ""
log_output "Note: This script checks region '$CURRENT_REGION'"
log_output "For multi-region analysis, run in each region with resources"
log_output "========================================"

echo ""
echo "Detailed report saved to: $OUTPUT_FILE"
echo "File size: $(ls -lh "$OUTPUT_FILE" | awk '{print $5}')"
