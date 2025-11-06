pub mod loader;
mod product_status;
mod util;

mod creator;
pub use creator::*;

use crate::graph::cvss::ScoreCreator;
use csaf::Csaf;

/// Extract scores from a CSAF document
pub fn extract_scores(csaf: &Csaf, creator: &mut ScoreCreator) {
    for vuln in csaf.vulnerabilities.iter().flatten() {
        let Some(vulnerability_id) = &vuln.cve else {
            // we only process CVEs
            continue;
        };

        for score in vuln.scores.iter().flatten() {
            let scores_to_process = [score.cvss_v2.as_ref(), score.cvss_v3.as_ref()];

            for cvss_value in scores_to_process.into_iter().flatten() {
                if let Ok(cvss) = serde_json::from_value::<cvss::Cvss>(cvss_value.clone()) {
                    creator.add((vulnerability_id.clone(), cvss));
                }
            }
        }
    }
}
