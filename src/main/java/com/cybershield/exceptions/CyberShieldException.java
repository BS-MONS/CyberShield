package com.cybershield.exceptions;

/**
 * Base checked exception for CyberShield (course: Exception.pdf — extends Exception).
 */
public class CyberShieldException extends Exception {

    private final String component;

    public CyberShieldException(String message) {
        super(message);
        this.component = "CyberShield";
    }

    public CyberShieldException(String component, String message) {
        super(message);
        this.component = component;
    }

    public CyberShieldException(String component, String message, Throwable cause) {
        super(message, cause);
        this.component = component;
    }

    public final String getComponent() {
        return component;
    }
}
