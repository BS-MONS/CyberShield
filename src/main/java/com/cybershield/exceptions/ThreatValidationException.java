package com.cybershield.exceptions;

/**
 * Unchecked exception thrown when a security rule or threat event fails validation.
 * Demonstrates custom RuntimeException with super(message) (course: Exception.pdf).
 */
public class ThreatValidationException extends RuntimeException {

    public ThreatValidationException(String message) {
        super(message);
    }

    public ThreatValidationException(String message, Throwable cause) {
        super(message, cause);
    }
}
