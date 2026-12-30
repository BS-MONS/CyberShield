package com.cybershield.model;

public enum EventType {
    AUTH_SUCCESS("Authentication Success", false),
    AUTH_FAILURE("Authentication Failure", true),
    HTTP_REQUEST("HTTP Request", false),
    DATA_TRANSFER("Data Transfer", false),
    PORT_SCAN("Port Scan", true),
    DNS_QUERY("DNS Query", false),
    PRIVILEGE_ESCALATION("Privilege Escalation", true),
    FIREWALL_PROBE("Firewall Probe", true);

    private final String displayName;
    private final boolean inherentlySuspicious;

    EventType(String displayName, boolean inherentlySuspicious) {
        this.displayName = displayName;
        this.inherentlySuspicious = inherentlySuspicious;
    }

    public String getDisplayName() {
        return displayName;
    }

    public boolean isInherentlySuspicious() {
        return inherentlySuspicious;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
