//! Pure-Rust deterministic circle packing layout for Space Lens proportional storage bubbles.
//!
//! Zero external geometry dependencies and `#![forbid(unsafe_code)]` compliant.

/// Computed canvas position and size for a single directory bubble in Space Lens.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BubblePlacement {
    pub node_id: u32,
    pub cx: f32,
    pub cy: f32,
    pub radius: f32,
    pub alloc_bytes: u64,
    pub share: f32,
}

#[derive(Debug, Clone, Copy)]
struct LocalBubble {
    node_id: u32,
    alloc_bytes: u64,
    share: f32,
    x: f32,
    y: f32,
    r: f32,
}

const MIN_BASE_RADIUS: f32 = 18.0;
const MAX_BASE_RADIUS: f32 = 72.0;
const SPIRAL_ANGLE_STEP: f32 = 0.25;
const SPIRAL_RADIAL_FACTOR: f32 = 2.0;
const BUBBLE_GAP: f32 = 6.0;
const CANVAS_PAD: f32 = 12.0;
const MAX_SPIRAL_STEPS: usize = 100_000;

/// Deterministically spiral-pack up to `max_bubbles` positive-byte `(node_id, alloc_bytes)`
/// items into a `(width, height)` canvas with zero overlap and uniform padding.
pub fn pack_bubbles(
    items: &[(u32, u64)],
    width: f32,
    height: f32,
    max_bubbles: usize,
) -> Vec<BubblePlacement> {
    if max_bubbles == 0 || width <= 0.0 || height <= 0.0 {
        return Vec::new();
    }

    let mut positive: Vec<(u32, u64)> = items.iter().copied().filter(|&(_, b)| b > 0).collect();
    if positive.is_empty() {
        return Vec::new();
    }

    let total_bytes: u64 = positive
        .iter()
        .fold(0u64, |acc, &(_, b)| acc.saturating_add(b));
    if total_bytes == 0 {
        return Vec::new();
    }

    positive.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    positive.truncate(max_bubbles);

    let max_bytes = positive[0].1 as f64;
    let total_f64 = total_bytes as f64;

    let mut placed: Vec<LocalBubble> = Vec::with_capacity(positive.len());

    for (idx, (node_id, alloc_bytes)) in positive.into_iter().enumerate() {
        let share = ((alloc_bytes as f64) / total_f64).clamp(0.0, 1.0) as f32;
        let sqrt_ratio = ((alloc_bytes as f64) / max_bytes).clamp(0.0, 1.0).sqrt() as f32;
        let r = MIN_BASE_RADIUS + (MAX_BASE_RADIUS - MIN_BASE_RADIUS) * sqrt_ratio;

        if idx == 0 {
            placed.push(LocalBubble {
                node_id,
                alloc_bytes,
                share,
                x: 0.0,
                y: 0.0,
                r,
            });
            continue;
        }

        let mut angle = 0.0f32;
        let mut chosen_x = 0.0f32;
        let mut chosen_y = 0.0f32;
        for _ in 0..MAX_SPIRAL_STEPS {
            angle += SPIRAL_ANGLE_STEP;
            let dist = SPIRAL_RADIAL_FACTOR * angle;
            let cx = dist * angle.cos();
            let cy = dist * angle.sin();
            let overlaps = placed.iter().any(|p| {
                let min_dist = r + p.r + BUBBLE_GAP;
                (cx - p.x).hypot(cy - p.y) < min_dist
            });
            if !overlaps {
                chosen_x = cx;
                chosen_y = cy;
                break;
            }
        }

        placed.push(LocalBubble {
            node_id,
            alloc_bytes,
            share,
            x: chosen_x,
            y: chosen_y,
            r,
        });
    }

    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for p in &placed {
        min_x = min_x.min(p.x - p.r);
        max_x = max_x.max(p.x + p.r);
        min_y = min_y.min(p.y - p.r);
        max_y = max_y.max(p.y + p.r);
    }

    let bbox_w = (max_x - min_x).max(1.0);
    let bbox_h = (max_y - min_y).max(1.0);
    let bbox_cx = (min_x + max_x) * 0.5;
    let bbox_cy = (min_y + max_y) * 0.5;

    let pad = CANVAS_PAD.min((width * 0.25).min(height * 0.25));
    let avail_w = (width - 2.0 * pad).max(1.0);
    let avail_h = (height - 2.0 * pad).max(1.0);

    let max_scale = if placed.len() <= 4 { 1.15 } else { 1.0 };
    let scale = (avail_w / bbox_w).min(avail_h / bbox_h).min(max_scale);

    let canvas_cx = width * 0.5;
    let canvas_cy = height * 0.5;

    placed
        .into_iter()
        .map(|p| BubblePlacement {
            node_id: p.node_id,
            cx: canvas_cx + (p.x - bbox_cx) * scale,
            cy: canvas_cy + (p.y - bbox_cy) * scale,
            radius: p.r * scale,
            alloc_bytes: p.alloc_bytes,
            share: p.share,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_bubbles_empty_and_zero_bytes() {
        assert!(pack_bubbles(&[], 640.0, 420.0, 12).is_empty());
        assert!(pack_bubbles(&[(1, 0), (2, 0)], 640.0, 420.0, 12).is_empty());
        assert!(pack_bubbles(&[(1, 1024)], 640.0, 420.0, 0).is_empty());
    }

    #[test]
    fn test_pack_bubbles_single_item_centered_and_contained() {
        let width = 500.0;
        let height = 360.0;
        let out = pack_bubbles(&[(42, 10 * 1024 * 1024)], width, height, 14);
        assert_eq!(out.len(), 1);
        let b = out[0];
        assert_eq!(b.node_id, 42);
        assert!((b.cx - width * 0.5).abs() < 1e-3);
        assert!((b.cy - height * 0.5).abs() < 1e-3);
        assert!((b.share - 1.0).abs() < 1e-5);
        assert!(b.radius > 0.0);
        assert!(b.cx - b.radius >= 0.0 && b.cx + b.radius <= width);
        assert!(b.cy - b.radius >= 0.0 && b.cy + b.radius <= height);
    }

    #[test]
    fn test_pack_bubbles_14_skewed_items_no_overlap_and_contained() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let items = [
            (1, 100 * GIB),
            (2, 42 * GIB),
            (3, 19 * GIB),
            (4, 8 * GIB),
            (5, 4 * GIB),
            (6, 2 * GIB),
            (7, 900 * MIB),
            (8, 450 * MIB),
            (9, 200 * MIB),
            (10, 80 * MIB),
            (11, 32 * MIB),
            (12, 12 * MIB),
            (13, 4 * MIB),
            (14, MIB),
        ];

        for &(width, height) in &[(640.0, 440.0), (420.0, 320.0)] {
            let out = pack_bubbles(&items, width, height, 14);
            assert_eq!(out.len(), 14);

            // Sorted descending by bytes.
            for w in out.windows(2) {
                assert!(w[0].alloc_bytes >= w[1].alloc_bytes);
            }

            // Full containment inside [0..width, 0..height].
            for b in &out {
                assert!(
                    b.cx - b.radius >= -0.01 && b.cx + b.radius <= width + 0.01,
                    "bubble {} horizontal bounds overflow on {width}x{height}: {b:?}",
                    b.node_id
                );
                assert!(
                    b.cy - b.radius >= -0.01 && b.cy + b.radius <= height + 0.01,
                    "bubble {} vertical bounds overflow on {width}x{height}: {b:?}",
                    b.node_id
                );
            }

            // Strictly zero pairwise overlap (hypot >= r1 + r2 - 0.5).
            for i in 0..out.len() {
                for j in (i + 1)..out.len() {
                    let a = out[i];
                    let b = out[j];
                    let dist = (a.cx - b.cx).hypot(a.cy - b.cy);
                    assert!(
                        dist >= a.radius + b.radius - 0.5,
                        "overlap between {} and {}: dist={dist}, r1+r2={}",
                        a.node_id,
                        b.node_id,
                        a.radius + b.radius
                    );
                }
            }
        }
    }
}
