package com.sparrowwallet.sparrow.net;

import com.sparrowwallet.drongo.protocol.HeaderChainState;
import com.sparrowwallet.drongo.protocol.HeaderCheckpoints;
import com.sparrowwallet.drongo.protocol.Sha256Hash;

import java.io.File;
import java.math.BigInteger;

/**
 * What header verification stands on: a set of anchored heights whose hashes are taken as known, the highest of which seeds a validator for the
 * headers above it. Headers below the highest anchored height are verified by hash linkage to the nearest anchored height at or above them.
 * <p>
 * The default is the per-network checkpoints compiled into the binary. A Nova anchor (net.nova.NovaAnchor) instead stands on a verified folding proof
 * of the header chain, which also audits the compiled checkpoints it overlaps.
 */
public interface ChainAnchor {
    /** The highest anchored height: the header store holds the headers above it. */
    int getMaxHeight();

    /** The hash at an anchored height. */
    Sha256Hash getHash(int anchoredHeight);

    /** The smallest anchored height at or above the given height, which must lie between 0 and getMaxHeight(). */
    int getPinnedHeightAtOrAbove(int height);

    /** A validator anchored at getMaxHeight(), ready to accept the header above it. */
    HeaderValidator newChainState();

    /** The directory holding this anchor's header store. Anchors that validate differently keep their stores apart. */
    File getStoreDir(File headersDir);

    /** A short description for logs and the user. */
    String describe();

    /**
     * The compiled-in checkpoints, as upstream Sparrow verifies against. One anchor per checkpoint set, so that a loaded store can tell by identity
     * whether it still stands on the current anchor.
     */
    static ChainAnchor of(HeaderCheckpoints checkpoints) {
        return CheckpointAnchor.ANCHORS.computeIfAbsent(checkpoints, CheckpointAnchor::new);
    }

    final class CheckpointAnchor implements ChainAnchor {
        private static final java.util.Map<HeaderCheckpoints, CheckpointAnchor> ANCHORS = new java.util.concurrent.ConcurrentHashMap<>();

        private final HeaderCheckpoints checkpoints;

        CheckpointAnchor(HeaderCheckpoints checkpoints) {
            this.checkpoints = checkpoints;
        }

        @Override
        public int getMaxHeight() {
            return checkpoints.getMaxHeight();
        }

        @Override
        public Sha256Hash getHash(int anchoredHeight) {
            return checkpoints.getHash(anchoredHeight);
        }

        @Override
        public int getPinnedHeightAtOrAbove(int height) {
            return checkpoints.getPinnedHeightAtOrAbove(height);
        }

        @Override
        public HeaderValidator newChainState() {
            HeaderChainState state = checkpoints.newChainState();
            return new HeaderValidator() {
                @Override
                public void add(com.sparrowwallet.drongo.protocol.BlockHeader header) {
                    state.add(header);
                }

                @Override
                public int getHeight() {
                    return state.getHeight();
                }

                @Override
                public Sha256Hash getHash() {
                    return state.getHash();
                }

                @Override
                public BigInteger getChainWork() {
                    return state.getChainWork();
                }
            };
        }

        @Override
        public File getStoreDir(File headersDir) {
            return headersDir;
        }

        @Override
        public String describe() {
            return "compiled-in checkpoints to height " + checkpoints.getMaxHeight();
        }

        public HeaderCheckpoints getCheckpoints() {
            return checkpoints;
        }
    }
}
