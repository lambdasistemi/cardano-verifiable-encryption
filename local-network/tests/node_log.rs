//! What is read from the log of the node. The lines are the ones cardano-node 10.7.0 wrote.

use verifiable_encryption_local_network::node_log::{
    adopted_blocks, forging_switches, AdoptedBlock,
};

const LOG: &str = "\
[2026-12-05 06:42:41.0219Z][epyc:Startup.BlockForgingUpdate](Info,5) Performing block forging reconfiguration: Disabling block forging, to enable it please make the credentials files available again and then re-trigger reconfiguration via SIGHUP signal.
[2026-12-05 06:42:46.9431Z][epyc:Startup.BlockForgingUpdate](Info,61) Performing block forging reconfiguration: Enabling block forging. To disable it please move/rename/remove the credentials files and then trigger reconfiguration via SIGHUP signal.
[2026-12-05 06:42:46.9445Z][epyc:Forge.Loop.ForgedBlock](Info,64) Forged block in slot 3
[2026-12-05 06:42:46.9462Z][epyc:ChainDB.AddBlockEvent.AddedToCurrentChain](Notice,19) Chain extended, new tip: a33a3332142752dce600c3e19e6fbf2672407d00a9d531255ebfd2fae21fe4a5 at slot 3
[2026-12-05 06:42:46.9464Z][epyc:Forge.Loop.AdoptedBlock](Info,64) Adopted block forged in slot 3: a33a3332142752dce600c3e19e6fbf2672407d00a9d531255ebfd2fae21fe4a5
[2026-12-05 06:42:47.0014Z][epyc:Forge.Loop.ForgedBlock](Info,64) Forged block in slot 4
[2026-12-05 06:42:47.0040Z][epyc:Forge.Loop.AdoptedBlock](Info,64) Adopted block forged in slot 4: 08ff012b056e217b281ba1c4875f824f85cb439a6a1ffc6a376f6e8ec62945bd
[2026-12-05 06:42:51.9915Z][epyc:Startup.BlockForgingUpdate](Info,68) Performing block forging reconfiguration: Disabling block forging, to enable it please make the credentials files available again and then re-trigger reconfiguration via SIGHUP signal.
";

#[test]
fn the_adopted_blocks_are_the_slot_and_hash_of_each_adoption_line_in_order() {
    assert_eq!(
        adopted_blocks(LOG),
        vec![
            AdoptedBlock {
                slot: 3,
                hash: "a33a3332142752dce600c3e19e6fbf2672407d00a9d531255ebfd2fae21fe4a5".into()
            },
            AdoptedBlock {
                slot: 4,
                hash: "08ff012b056e217b281ba1c4875f824f85cb439a6a1ffc6a376f6e8ec62945bd".into()
            },
        ]
    );
}

#[test]
fn a_log_with_no_adoption_has_no_adopted_blocks() {
    // The same reader finds the adoptions of a log that has them.
    assert_eq!(adopted_blocks(LOG).len(), 2);
    assert!(adopted_blocks("").is_empty());
    assert!(
        adopted_blocks("Forged block in slot 3\nChain extended, new tip: aa at slot 3\n")
            .is_empty()
    );
}

#[test]
fn the_forging_switches_are_counted_as_enabled_then_disabled() {
    assert_eq!(forging_switches(LOG), (1, 2));
    assert_eq!(forging_switches(""), (0, 0));
}
