package com.cybershield.exceptions;

/**
 * Unchecked exception for invalid queue capacity (course: Exception.pdf — RuntimeException).
 * Extends IllegalArgumentException for full compatibility with existing callers/tests.
 */
public class InvalidQueueCapacityException extends IllegalArgumentException {

    private final int invalidCapacity;

    public InvalidQueueCapacityException(int invalidCapacity) {
        super("Queue capacity must be positive, got: " + invalidCapacity);
        this.invalidCapacity = invalidCapacity;
    }

    public InvalidQueueCapacityException(String message) {
        super(message);
        this.invalidCapacity = -1;
    }

    public final int getInvalidCapacity() {
        return invalidCapacity;
    }
}
