#!/bin/bash

# WordPress Plugin Brute-Force Script
# Usage: ./wp_plugin_bruteforce.sh <target_url> <wordlist_path>

TARGET_URL="$1"
WORDLIST="$2"

if [ -z "$TARGET_URL" ] || [ -z "$WORDLIST" ]; then
    echo "Usage: $0 <target_url> <wordlist_path>"
    echo "Example: $0 http://172.20.0.3:9090 /tmp/wp_plugin_wordlist.txt"
    exit 1
fi

echo "[*] Starting WordPress plugin enumeration..."
echo "[*] Target: $TARGET_URL"
echo "[*] Wordlist: $WORDLIST"
echo ""

# Counter
found=0
tested=0

while IFS= read -r plugin; do
    # Skip empty lines
    [ -z "$plugin" ] && continue
    
    # Strip carriage return (Windows line endings)
    plugin=$(echo "$plugin" | tr -d '\r')
    
    ((tested++))
    
    # Check if readme.txt exists (primary method)
    status=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/wp-content/plugins/$plugin/readme.txt")
    
    if [ "$status" = "200" ]; then
        # Plugin found with readme! Get version
        version=$(curl -s "$TARGET_URL/wp-content/plugins/$plugin/readme.txt" | grep -i "stable tag" | head -1 | sed 's/.*: //' | tr -d '\r')
        
        if [ -z "$version" ]; then
            version="N/A"
        fi
        
        echo "[+] FOUND: $plugin | Version: $version"
        ((found++))
    else
        # Fallback: Check if plugin directory exists (returns 301/302 redirect or directory listing)
        dir_status=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/wp-content/plugins/$plugin/")
        
        if [ "$dir_status" = "301" ] || [ "$dir_status" = "302" ] || [ "$dir_status" = "200" ]; then
            # Plugin directory exists but no readme.txt
            echo "[+] FOUND: $plugin | Version: N/A (no readme.txt)"
            ((found++))
        fi
    fi
done < "$WORDLIST"

echo ""
echo "[*] Enumeration complete. Tested $tested plugins, found $found plugins."
