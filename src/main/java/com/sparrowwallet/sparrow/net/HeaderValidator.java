package com.sparrowwallet.sparrow.net;

import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.VerificationException;

import java.math.BigInteger;

/**
 * A rolling validator of the headers above a chain anchor: the compiled-in checkpoint rules (drongo's HeaderChainState), or the full consensus
 * header rules seeded from a state proven by a Nova folding proof (NovaChainState). The header store only appends what a validator accepts.
 * <p>
 * Chain work is only comparable between two validators built from the same anchor, which is how reorg candidates are measured against the store.
 */
public interface HeaderValidator {
    void add(BlockHeader header) throws VerificationException;

    int getHeight();

    Sha256Hash getHash();

    BigInteger getChainWork();
}
