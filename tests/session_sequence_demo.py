from tests.log_validation_demo import validate_sequence

# Test 1: Connection without authentication
event_types = [
    "connection_received",
    "connection_closed"
]

assert validate_sequence(event_types) is True

print("[PASS] Connection without authentication")

# Test 2: Multiple authentication failures
event_types = [
    "connection_received",
    "authentication_failed",
    "authentication_failed",
    "authentication_failed",
    "connection_closed"
]

assert validate_sequence(event_types) is True

print("[PASS] Multiple authentication failures")
# Test 3: Connection error before authentication
event_types = [
    "connection_received",
    "connection_error",
    "connection_closed"
]

assert validate_sequence(event_types) is True

print("[PASS] Connection error before authentication")
# Test 4: Authentication failure followed by connection error
event_types = [
    "connection_received",
    "authentication_failed",
    "authentication_failed",
    "connection_error",
    "connection_closed"
]

assert validate_sequence(event_types) is True

print("[PASS] Authentication failures followed by connection error")
# Test 5: Authentication after connection error
event_types = [
    "connection_received",
    "connection_error",
    "authentication_failed",
    "connection_closed"
]

assert validate_sequence(event_types) is False

print("[PASS] Authentication after connection error rejected")

# Test 6: Multiple connection errors
event_types = [
    "connection_received",
    "connection_error",
    "connection_error",
    "connection_closed"
]

assert validate_sequence(event_types) is False

print("[PASS] Multiple connection errors rejected")
# Test 7: Missing connection start
event_types = [
    "authentication_failed",
    "connection_closed"
]

assert validate_sequence(event_types) is False

print("[PASS] Missing connection start rejected")

# Test 8: Missing connection closure
event_types = [
    "connection_received",
    "authentication_failed"
]

assert validate_sequence(event_types) is False

print("[PASS] Missing connection closure rejected")

# Test 9: Unknown event type
event_types = [
    "connection_received",
    "unknown_event",
    "connection_closed"
]

assert validate_sequence(event_types) is False

print("[PASS] Unknown event type rejected")

# Test 10: Empty event sequence
event_types = []

assert validate_sequence(event_types) is False

print("[PASS] Empty event sequence rejected")