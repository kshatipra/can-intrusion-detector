# CAN intrusion detector

The control units in a car talk over a CAN bus, and a CAN message doesn't say who sent it. Someone who gets into the network can send fake messages, for example a wrong speed. This project simulates such attacks and tries to notice them.

The idea is simple: most CAN messages repeat at a fixed rate. The detector learns this rate from normal driving and then reports

- messages with an ID it has never seen
- messages that suddenly come too often
- messages that stop coming

```
python main.py
```

It needs only Python 3.12 or newer, no extra packages. It tries each attack 100 times:

```
normal driving: 0 false alarms in 33 minutes

attack       found  after (typical)  alert
flood       100/100             0 ms  unknown ID
fake speed  100/100            44 ms  too many
silence     100/100            95 ms  missing
takeover      0/100                -  -
```

- **flood**: the attacker blocks the bus with messages that have the highest priority
- **fake speed**: wrong speeds are sent in between the real ones
- **silence**: the control unit that sends the speed is switched off
- **takeover**: the attacker switches the real sender off and takes its place with the same timing

The takeover is never found, and it can't be with this method, because the timing looks completely normal. The usual answer to that is a signature in each message that an attacker can't copy (AUTOSAR calls it SecOC).

## The code

- `traffic.py`: simulates the messages and the attacks
- `detector.py`: learns and checks. All limits are at the top of the file.
- `main.py`: counts how often each attack is found

Tests: `pip install -r requirements.txt`, then `pytest`

## Limits

All traffic is simulated, and it is much tidier than a real car: five messages instead of a hundred or more, and none that are sent only when something happens. On real data there would be false alarms. The detector only reports and doesn't block anything.
