//! Plain-text-first query parser and sound regex HIR-to-trigram planner for Lode.

pub mod parser;
pub mod planner;

pub use lode_core::{TrigramPlan, fold_ascii_lower, pack_trigram, pack_trigram_lower};
pub use parser::{ParsedQuery, QueryOptions, QueryTerm, parse_query};
pub use planner::{build_literal_plan, build_query_plan, build_regex_plan};
