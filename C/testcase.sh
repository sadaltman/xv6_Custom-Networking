#!/bin/bash

# This script runs a suite of difficult test cases for the 'bakery' C program.
# It automatically verifies output where possible and provides a final score.
#
# Assumes the compiled 'bakery' executable is in the current directory.
#
# KEY DESIGN INSIGHTS based on problem specification:
# 1. "A customer will not enter the office bakery if it is filled to capacity"
#    → Immediate rejection at arrival time, NO waiting queue outside
# 2. Payment happens via single cash register mutex
#    → Customers may leave out-of-order due to payment race conditions
# 3. Sofa seats are reserved once taken until customer leaves
#    → Standing customers take seats in FIFO order as they free up

# --- Configuration ---
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
TIMEOUT_SECONDS=90

# --- State ---
passed_count=0
failed_count=0
total_tests=0
passed_tests=()
failed_tests=()

# --- Setup ---
if [ ! -f "./bakery" ]; then
    echo -e "${RED}Error: The './bakery' executable was not found."
    echo -e "Please compile your C program first (e.g., gcc bakery.c -o bakery -lpthread)${NC}"
    exit 1
fi

# --- Test Runner Function ---
run_test() {
    local test_num=$1
    local description=$2
    local input_data=$3
    local verify_cmd=$4
    local manual_verify_prompt=$5
    local input_file="input${test_num}.txt"
    local output_file="output${test_num}.log"

    total_tests=$((total_tests + 1))
    echo -e "${YELLOW}--- Running Test Case ${test_num}: ${description} ---${NC}"
    echo -e "$input_data" > "$input_file"

    # Run the program with a timeout to catch deadlocks
    timeout $TIMEOUT_SECONDS ./bakery < "$input_file" > "$output_file" 2>&1
    local exit_code=$?

    local success=0

    if [ $exit_code -eq 124 ]; then
        echo -e "Result: ${RED}FAILED (Timeout - Potential Deadlock)${NC}"
    elif [ $exit_code -ne 0 ]; then
        echo -e "Result: ${RED}FAILED (Program Crashed - Exit Code $exit_code)${NC}"
    else
        # Execute the verification command
        if eval "$verify_cmd"; then
            echo -e "Result: ${GREEN}PASSED (Automated Check)${NC}"
            success=1
        else
            echo -e "Result: ${RED}FAILED (Automated Check)${NC}"
        fi
    fi

    if [ $success -eq 1 ]; then
        passed_count=$((passed_count + 1))
        passed_tests+=("Test ${test_num}: ${description}")
    else
        failed_count=$((failed_count + 1))
        failed_tests+=("Test ${test_num}: ${description}")
        echo -e "${YELLOW}--- Failure Details for Test ${test_num} ---${NC}"
        echo "Verification command failed: [ $verify_cmd ]"
        echo "--- Full Output (output${test_num}.log) ---"
        cat "${output_file}"
        echo -e "${YELLOW}--------------------------------------${NC}"
    fi

    echo -e "Manual Verification: ${manual_verify_prompt}"
    echo -e "See '${output_file}' for full output.\n"
    sleep 1 # Small delay between tests
}

# --- Test Case Definitions ---

run_test 1 "Overload Capacity" \
"$(for i in {1..30}; do echo "1 Customer 1$i"; done)
<EOF>" \
"entries=\$(grep -c 'Customer [0-9][0-9]* enters' output1.log); ignored_count=\$(grep -E 'Customer (126|127|128|129|130)' output1.log | wc -l); [ \"\$entries\" -eq 25 ] && [ \"\$ignored_count\" -eq 0 ]" \
"Verify only 25 customers enter, the last five are ignored."

run_test 2 "Verify standing waits for leaves" \
    "1 Customer 201
    1 Customer 202
    1 Customer 203
    1 Customer 204
    2 Customer 205
    2 Customer 206
    <EOF>" \
    "first_two_leaves=\$(grep 'Customer 20[1-4] leaves' output2.log | awk '{print \$1}' | sort -n || true); first_leave=\$(echo \"\$first_two_leaves\" | sed -n '1p' || true); second_leave=\$(echo \"\$first_two_leaves\" | sed -n '2p' || true); sit5=\$(grep -m1 'Customer 205 sits' output2.log | awk '{print \$1}' || true); sit6=\$(grep -m1 'Customer 206 sits' output2.log | awk '{print \$1}' || true); [ -n \"\$first_leave\" ] && [ -n \"\$second_leave\" ] && [ -n \"\$sit5\" ] && [ -n \"\$sit6\" ] && [ \"\$sit5\" -ge \"\$first_leave\" ] && [ \"\$sit6\" -ge \"\$second_leave\" ]" \
    "Verify a standing customer does not 'sit' until *after* a seated customer LEAVES the bakery."

run_test 3 "FIFO Sofa Service" \
"1 Customer 301
1 Customer 302
1 Customer 303
1 Customer 304
5 Customer 305
6 Customer 306
<EOF>" \
"sit305=\$(grep -m1 'Customer 305 sits' output3.log | cut -d' ' -f1 || true); sit306=\$(grep -m1 'Customer 306 sits' output3.log | cut -d' ' -f1 || true); [ -n \"\$sit305\" ] && [ -n \"\$sit306\" ] && [ \"\$sit305\" -lt \"\$sit306\" ]" \
"Confirm the earlier standing customer C305 gets a sofa seat before the later standing customer C306, proving FIFO among standing customers."

run_test 4 "Staggered Arrival and Continuous Flow" \
"1 Customer 401
2 Customer 402
3 Customer 403
4 Customer 404
5 Customer 405
<EOF>" \
"enters=\$(grep -c ' enters' output4.log); bakes=\$(grep -c 'bakes for' output4.log); payments=\$(grep -c 'accepts payment' output4.log); leaves=\$(grep -c ' leaves' output4.log); [ \"\$enters\" -eq 5 ] && [ \"\$bakes\" -eq 5 ] && [ \"\$payments\" -eq 5 ] && [ \"\$leaves\" -eq 5 ]" \
"Verify all 5 staggered arrivals are fully processed (enter, bake, pay, leave) without deadlock."

run_test 5 "Sofa Reservation Lock" \
"1 Customer 601
1 Customer 602
1 Customer 603
1 Customer 604
2 Customer 605
<EOF>" \
"first_leave_ts=\$(grep 'Customer 60[1-4] leaves' output5.log | awk '{print \$1}' | sort -n | head -n1 || true); sit_ts=\$(grep 'Customer 605 sits' output5.log | awk '{print \$1}' || true); [ -n \"\$first_leave_ts\" ] && [ -n \"\$sit_ts\" ] && [ \"\$sit_ts\" -ge \"\$first_leave_ts\" ]" \
"Verify Customer 605 does not 'sit' until *after* one of the original four LEAVES the bakery."

run_test 6 "Boundary Capacity Race Condition" \
"$(for i in {1..24}; do echo "1 Customer 8$i"; done)
2 Customer 825
2 Customer 826
<EOF>" \
"entries=\$(grep -c 'Customer [0-9][0-9]* enters' output6.log); ignored825=\$(grep 'Customer 825' output6.log | wc -l); ignored826=\$(grep 'Customer 826' output6.log | wc -l); [ \"\$entries\" -eq 25 ] && { [ \"\$ignored825\" -eq 0 ] && [ \"\$ignored826\" -gt 0 ]; } || { [ \"\$ignored825\" -gt 0 ] && [ \"\$ignored826\" -eq 0 ]; }" \
"With 24 in and 2 arriving simultaneously at t=2, verify only 25 enter and exactly one of the two is ignored."

run_test 7 "High Churn - Standing FIFO enforcement" \
"1 Customer 901
1 Customer 902
1 Customer 903
1 Customer 904
8 Customer 905
8 Customer 906
8 Customer 907
8 Customer 908
<EOF>" \
    "wave1_leaves=\$(grep 'Customer 90[1-4] leaves' output7.log | awk '{print \$1}' | sort -n || true); wave2_sits=\$(for id in 905 906 907 908; do grep -m1 \"Customer \$id sits\" output7.log | awk '{print \$1}'; done); if [ \$(echo \"\$wave1_leaves\" | wc -l) -eq 4 ] && [ \$(echo \"\$wave2_sits\" | wc -l) -eq 4 ]; then ok=1; i=1; for id in 905 906 907 908; do leave=\$(echo \"\$wave1_leaves\" | sed -n \"\${i}p\" ); sit=\$(echo \"\$wave2_sits\" | sed -n \"\${i}p\" ); [ -n \"\$leave\" ] || { ok=0; break; }; [ -n \"\$sit\" ] || { ok=0; break; }; [ \"\$sit\" -ge \"\$leave\" ] || { ok=0; break; }; if [ \$i -gt 1 ]; then prev=\$(echo \"\$wave2_sits\" | sed -n \"\$((i-1))p\" ); [ \"\$prev\" -lt \"\$sit\" ] || { ok=0; break; }; fi; i=\$((i+1)); done; [ \$ok -eq 1 ]; else false; fi" \
"Verify standing customers (905-908) take freed seats in FIFO order: each sitter's time >= corresponding leaver and sit times strictly increase."

run_test 8 "Idle Period (The Lull)" \
"1 Customer 1001
1 Customer 1002
20 Customer 1003
20 Customer 1004
<EOF>" \
"enters=\$(grep -c ' enters' output8.log); leaves=\$(grep -c ' leaves' output8.log); late_entry=\$(grep 'Customer 1003 enters' output8.log | cut -d' ' -f1); [ \"\$enters\" -eq 4 ] && [ \"\$leaves\" -eq 4 ] && [ \"\$late_entry\" -ge 20 ]" \
"Verify the system wakes cleanly after a long idle gap and fully serves the late arrivals."

run_test 9 "Flash Crowd Immediate Rejection" \
"$(for i in {1..25}; do echo "1 Customer 11$i"; done)
5 Customer 1126
5 Customer 1127
<EOF>" \
"entries=\$(grep -c 'Customer [0-9][0-9]* enters' output9.log); ignored1=\$(grep 'Customer 1126' output9.log | wc -l); ignored2=\$(grep 'Customer 1127' output9.log | wc -l); [ \"\$entries\" -eq 25 ] && [ \"\$ignored1\" -eq 0 ] && [ \"\$ignored2\" -eq 0 ]" \
"Late arrivals at t=5 must be ignored."

run_test 10 "Resource Cycling Hell" \
"$(for i in {1..4}; do echo "$i Customer 140$i"; done)
$(for i in {8..11}; do echo "$i Customer 141$i"; done)
$(for i in {12..15}; do echo "$i Customer 142$i"; done)
<EOF>" \
"leaves_count=\$(grep -c ' leaves' output10.log || echo 0); [ \"\$leaves_count\" -eq 12 ]" \
"Tests stability under high resource turnover; main goal is to ensure no deadlock and all customers finish."

run_test 11 "Max Concurrent Baking" \
"$(for i in {1..8}; do echo "1 Customer 13$((i))"; done)\n<EOF>" \
"max_bakes=\$(awk '/bakes for Customer/ {c[\$1]++} END {m=0; for(i in c) if(c[i]>m) m=c[i]; print m+0}' output11.log || echo 0); [ \"\$max_bakes\" -le 4 ]" \
"Verify no more than 4 bakes start at the same timestamp (oven limit)."

run_test 12 "Pay Before Accept" \
"1 Customer 1401
1 Customer 1402
<EOF>" \
"pay1=\$(grep -m1 'Customer 1401 pays' output12.log | cut -d' ' -f1 || true); acc1=\$(grep -m1 'accepts payment for Customer 1401' output12.log | cut -d' ' -f1 || true); pay2=\$(grep -m1 'Customer 1402 pays' output12.log | cut -d' ' -f1 || true); acc2=\$(grep -m1 'accepts payment for Customer 1402' output12.log | cut -d' ' -f1 || true); [ -n \"\$pay1\" ] && [ -n \"\$acc1\" ] && [ \"\$pay1\" -le \"\$acc1\" ] && [ -n \"\$pay2\" ] && [ -n \"\$acc2\" ] && [ \"\$pay2\" -le \"\$acc2\" ]" \
"Verify each customer 'pays' before a chef 'accepts payment' for them."

run_test 13 "Sofa Capacity Enforcement" \
"$(for i in {1..10}; do echo "1 Customer 15$((i))"; done)\n<EOF>" \
"max_sits=\$(awk '/sits/ {c[\$1]++} END {m=0; for(i in c) if(c[i]>m) m=c[i]; print m+0}' output13.log || echo 0); [ \"\$max_sits\" -le 4 ]" \
"Verify no more than 4 customers 'sit' at the same timestamp (sofa size)."

run_test 14 "Standing Room to Sofa FIFO" \
"1 Customer 1701
1 Customer 1702
1 Customer 1703
1 Customer 1704
2 Customer 1705
3 Customer 1706
<EOF>" \
"sit5_ts=\$(grep -m1 'Customer 1705 sits' output14.log | cut -d' ' -f1 || true); sit6_ts=\$(grep -m1 'Customer 1706 sits' output14.log | cut -d' ' -f1 || true); [ -n \"\$sit5_ts\" ] && [ -n \"\$sit6_ts\" ] && [ \"\$sit5_ts\" -lt \"\$sit6_ts\" ]" \
"Confirm the longest-waiting standing customer (C1705) gets a sofa seat before the later one (C1706)."

run_test 15 "Chef Priority Under Load" \
"1 Customer 2001
1 Customer 2002
5 Customer 2003
<EOF>" \
"first_payment_ts=\$(grep 'accepts payment for Customer 200[1-2]' output15.log | cut -d' ' -f1 | sort -n | head -n1 || true); bake_ts=\$(grep -m1 'bakes for Customer 2003' output15.log | cut -d' ' -f1 || true); [ -n \"\$first_payment_ts\" ] && [ -n \"\$bake_ts\" ] && [ \"\$first_payment_ts\" -lt \"\$bake_ts\" ]" \
"Ensure chefs start pending payments before initiating new bakes when both are available."

run_test 16 "Latent Service Wake-Up" \
"1 Customer 2101
1 Customer 2102
1 Customer 2103
1 Customer 2104
2 Customer 2105
<EOF>" \
"first_payment_ts=\$(grep 'accepts payment for Customer 210[1-4]' output16.log | cut -d' ' -f1 | sort -n | head -n1 || true); bake5_ts=\$(grep -m1 'bakes for Customer 2105' output16.log | cut -d' ' -f1 || true); if [ -n \"\$first_payment_ts\" ] && [ -n \"\$bake5_ts\" ]; then chef_free_ts=$((first_payment_ts + 2)); [ \"\$bake5_ts\" -ge \"\$chef_free_ts\" ]; else false; fi" \
"Confirm the waiting customer C2105 is served only after a chef becomes free from a full prior task."


run_test 17 "Pipeline Timing Check" \
"1 Customer 2201
<EOF>" \
"[ \$(grep \"^1 \" output17.log | grep -c \"enters\") -eq 1 ] && [ \$(grep \"^2 \" output17.log | grep -c \"sits\") -eq 1 ] && [ \$(grep \"^3 \" output17.log | grep -c \"requests cake\") -eq 1 ] && [ \$(grep \"^4 \" output17.log | grep -c \"bakes for\") -eq 1 ] && [ \$(grep \"^6 \" output17.log | grep -c \"pays\") -eq 1 ] && [ \$(grep \"^7 \" output17.log | grep -c \"accepts payment\") -eq 1 ] && [ \$(grep \"^7 \" output17.log | grep -E -c \"Chef [1-4]\") -eq 1 ] && [ \$(grep \"^9 \" output17.log | grep -c \"leaves\") -eq 1 ]" \
"Verify the timing and presence of key actions for a single, uncontested customer."

run_test 18 "Starvation of Standing Customers" \
"1 Customer 2301
1 Customer 2302
1 Customer 2303
1 Customer 2304
2 Customer 2305
10 Customer 2306
<EOF>" \
"sit5=\$(grep -m1 'Customer 2305 sits' output18.log | cut -d' ' -f1 || true); sit6=\$(grep -m1 'Customer 2306 sits' output18.log | cut -d' ' -f1 || true); [ -n \"\$sit5\" ] && [ -n \"\$sit6\" ] && [ \"\$sit5\" -le \"\$sit6\" ]" \
"Verify standing customer C2305 gets seat before or at the same time as new arrival C2306, preventing starvation."

run_test 19 "Zero Customer Input" \
"<EOF>" \
"lines=\$(wc -l < output19.log); [ \"\$lines\" -eq 0 ]" \
"Verify program exits cleanly with no output for empty input."

run_test 20 "A Single Customer with No Contention" \
"1 Customer 2701
<EOF>" \
"enters=\$(grep -c 'enters' output20.log); sits=\$(grep -c 'sits' output20.log); requests=\$(grep -c 'requests cake' output20.log); bakes=\$(grep -c 'bakes for' output20.log); pays=\$(grep -c 'pays' output20.log); accepts=\$(grep -c 'accepts payment' output20.log); leaves=\$(grep -c 'leaves' output20.log); [ \"\$enters\" -eq 1 ] && [ \"\$sits\" -eq 1 ] && [ \"\$requests\" -eq 1 ] && [ \"\$bakes\" -eq 1 ] && [ \"\$pays\" -eq 1 ] && [ \"\$accepts\" -eq 1 ] && [ \"\$leaves\" -eq 1 ]" \
"Verify a single customer completes all stages without issues."

run_test 21 "Full Standing Room" \
"$(for i in {1..25}; do echo "1 Customer 28$i"; done)
<EOF>" \
"entries=\$(grep -c 'Customer [0-9][0-9]* enters' output21.log); initial_sits=\$(grep '^2 ' output21.log | grep -c 'sits'); [ \"\$entries\" -eq 25 ] && [ \"\$initial_sits\" -eq 4 ]" \
"Verify all 25 customers enter, but only 4 can sit initially."

# --- Final Report ---
echo -e "\n${YELLOW}--- Test Suite Complete ---${NC}\n--- Summary ---"
echo "Total Tests: ${total_tests}"
echo -e "${GREEN}Passed: ${passed_count}${NC}"
echo -e "${RED}Failed: ${failed_count}${NC}"

if [ $total_tests -gt 0 ]; then
    score=$(echo "scale=2; ($passed_count / $total_tests) * 100" | bc)
    echo -e "Final Score: ${score}%"
fi
echo

if [ ${#passed_tests[@]} -gt 0 ]; then
    echo -e "${GREEN}Passing Tests:${NC}"; for test in "${passed_tests[@]}"; do echo "  - ${test}"; done
fi

if [ ${#failed_tests[@]} -gt 0 ]; then
    echo -e "${RED}Failing Tests:${NC}"; for test in "${failed_tests[@]}"; do echo "  - ${test}"; done
fi
echo

# --- Cleanup ---
echo -e "${YELLOW}--- Cleaning up generated files ---${NC}"
rm -f input*.txt output*.log
echo "Done."