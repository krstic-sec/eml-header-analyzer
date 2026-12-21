package com.eml.analyzer.model;

/**
 * Method through which an email evidence item entered the local forensic workbench.
 */
public enum AcquisitionMethod {
    /** Binary-exact bytes streamed from a multipart {@code .eml} file upload. */
    FILE_UPLOAD,

    /** UTF-8 encoded text submitted via the raw RFC 5322 input endpoint. */
    RAW_EMAIL_INPUT
}
