# Fighting for the resources

Build
- Requires GCC and pthreads
- From this folder:
	- make

Run
- Provide input on stdin, terminated by a line containing <EOF>
- Format per line: <time_stamp> Customer <id>

Example

Input:
21 Customer 1245
22 Customer 2356
23 Customer 3157
24 Customer 4890
25 Customer 5123
26 Customer 6382
<EOF>

Run:
./bakery < input.txt

Notes
- Time advances in integer ticks.
- Customer actions log when they start. Chef actions take 2 seconds (ticks); customer actions take 1 second (tick).
- Chefs prioritize accepting payment over baking. Payment is serialized by a single register.
- Sofa has capacity 4; shop capacity 25. Seats are reserved until the customer leaves.