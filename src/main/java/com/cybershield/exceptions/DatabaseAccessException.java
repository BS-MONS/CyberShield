package com.cybershield.exceptions;

/**
 * Checked exception for JDBC / SQLite persistence errors (course: Exception.pdf).
 */
public class DatabaseAccessException extends CyberShieldException {

    public DatabaseAccessException(String message) {
        super("DatabaseManager", message);
    }

    public DatabaseAccessException(String message, Throwable cause) {
        super("DatabaseManager", message, cause);
    }
}
