package com.sparrowwallet.sparrow.net.nova;

/**
 * A Nova proof, its receipt, or the anchor built from it could not be accepted.
 */
public class NovaVerificationException extends Exception {
    public NovaVerificationException(String message) {
        super(message);
    }

    public NovaVerificationException(String message, Throwable cause) {
        super(message, cause);
    }
}
