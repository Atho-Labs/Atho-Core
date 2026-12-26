// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Shared mnemonic and recovery-phrase UI widgets.
use super::widgets;
use atho_wallet::mnemonic::{
    normalize_mnemonic_words, wordlist::WORDLIST, DEFAULT_MNEMONIC_WORD_COUNT,
};
use eframe::egui;

pub(crate) const SUPPORTED_MNEMONIC_WORD_COUNTS: [usize; 3] = [12, 24, 48];

pub(crate) fn empty_words(count: usize) -> Vec<String> {
    vec![String::new(); count.max(1)]
}

pub(crate) fn words_from_sentence(sentence: &str) -> Vec<String> {
    let words = normalize_mnemonic_words(sentence);
    if words.is_empty() {
        empty_words(DEFAULT_MNEMONIC_WORD_COUNT)
    } else {
        words
    }
}

pub(crate) fn mnemonic_sentence_from_words(words: &[String]) -> Result<String, String> {
    let normalized = words
        .iter()
        .map(|word| normalize_word(word))
        .collect::<Vec<_>>();
    let filled = normalized.iter().filter(|word| !word.is_empty()).count();
    if filled == 0 {
        return Err(String::from("Mnemonic phrase is required"));
    }

    let missing_positions = normalized
        .iter()
        .enumerate()
        .filter_map(|(index, word)| word.is_empty().then_some(index + 1))
        .collect::<Vec<_>>();
    if !missing_positions.is_empty() {
        return Err(format!(
            "Mnemonic is missing word(s) at position(s): {}",
            missing_positions
                .iter()
                .map(|position| position.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    Ok(normalized.join(" "))
}

pub(crate) fn render_word_count_picker(
    ui: &mut egui::Ui,
    selected_count: &mut usize,
) -> Option<usize> {
    let mut changed_to = None;
    ui.horizontal_wrapped(|ui| {
        widgets::muted_label(ui, "Word count");
        for count in SUPPORTED_MNEMONIC_WORD_COUNTS {
            let selected = *selected_count == count;
            let label = format!("{count} words");
            if widgets::compact_tab(ui, selected, &label, 92.0).clicked() {
                *selected_count = count;
                changed_to = Some(count);
            }
        }
    });
    changed_to
}

pub(crate) fn render_word_grid(
    ui: &mut egui::Ui,
    words: &mut Vec<String>,
    editable: bool,
    id_source: &str,
    auto_resize_on_paste: bool,
) {
    let available_width = widgets::finite_available_width(ui, 480.0);
    let columns = mnemonic_grid_columns(available_width, words.len());
    let spacing = (columns.saturating_sub(1)) as f32 * 8.0;
    let card_width = ((available_width - spacing) / columns as f32).clamp(92.0, 160.0);
    // A suggestion must survive the pointer-down frame that takes focus away
    // from TextEdit. Otherwise it disappears before pointer-up can click it.
    // Store only the active index, never phrase text, in egui's temporary data.
    let active_id = ui.make_persistent_id((id_source, "suggestion_owner"));
    let mut active_word = ui.data_mut(|data| data.get_temp::<usize>(active_id));
    let field_ids = ui.make_persistent_id((id_source, "mnemonic_word"));
    let mut active_rect = None;

    egui::Grid::new(id_source)
        .num_columns(columns)
        .spacing([8.0, 8.0])
        .show(ui, |ui| {
            for index in 0..words.len() {
                let mut maybe_distribution = None;
                let mut accepted_suggestion = None;
                let mut advance_focus = false;
                let field_id = field_ids.with(index);
                egui::Frame::none()
                    .fill(widgets::shell_bg())
                    .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
                    .inner_margin(egui::Margin::symmetric(8.0, 6.0))
                    .show(ui, |ui| {
                        ui.set_width(card_width);
                        ui.label(
                            egui::RichText::new(format!("{:02}", index + 1))
                                .size(12.5)
                                .monospace()
                                .color(widgets::muted()),
                        );
                        ui.add_space(2.0);
                        if editable {
                            let response = ui.add_sized(
                                [card_width - 16.0, 28.0],
                                egui::TextEdit::singleline(&mut words[index])
                                    .id(field_id)
                                    .hint_text("word"),
                            );
                            if response.changed() {
                                maybe_distribution =
                                    Some((index, normalized_tokens_from_input(&words[index])));
                            }
                            if response.has_focus() {
                                active_word = Some(index);
                            }
                            if active_word == Some(index) && ui.is_rect_visible(response.rect) {
                                active_rect = Some(response.rect);
                            }
                            if active_word == Some(index)
                                && (response.has_focus() || response.lost_focus())
                            {
                                let normalized = normalize_word(&words[index]);
                                let suggestions = mnemonic_suggestions(&normalized);
                                let accept_key = ui.input_mut(|input| {
                                    input.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
                                        || input.consume_key(egui::Modifiers::NONE, egui::Key::Tab)
                                });
                                if accept_key {
                                    if mnemonic_word_is_valid(&normalized) {
                                        accepted_suggestion = Some(normalized.clone());
                                        advance_focus = true;
                                    } else if let Some(suggestion) = suggestions.first() {
                                        accepted_suggestion = Some((*suggestion).to_string());
                                        advance_focus = true;
                                    }
                                }
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(words[index].as_str())
                                    .size(13.0)
                                    .strong()
                                    .color(widgets::text()),
                            );
                        }
                    });

                if let Some((start_index, tokens)) = maybe_distribution {
                    if tokens.len() <= 1 {
                        words[start_index] = tokens.into_iter().next().unwrap_or_default();
                    } else {
                        if auto_resize_on_paste
                            && start_index == 0
                            && SUPPORTED_MNEMONIC_WORD_COUNTS.contains(&tokens.len())
                        {
                            words.resize_with(tokens.len(), String::new);
                            words.truncate(tokens.len());
                        }
                        for (offset, token) in tokens.into_iter().enumerate() {
                            let target = start_index + offset;
                            if target >= words.len() {
                                break;
                            }
                            words[target] = token;
                        }
                    }
                }

                if let Some(suggestion) = accepted_suggestion {
                    words[index] = suggestion;
                    active_word = None;
                }

                if advance_focus && index + 1 < words.len() {
                    let next_id = field_ids.with(index + 1);
                    ui.memory_mut(|memory| memory.request_focus(next_id));
                }

                if (index + 1) % columns == 0 {
                    ui.end_row();
                }
            }
        });
    // Keep suggestions beside the field even for long 24/48-word phrases.
    // A strip after the whole grid would be below the fold. This popup does
    // not alter card sizes or move a target during a click.
    if editable {
        if let (Some(index), Some(rect)) = (
            active_word.filter(|index| *index < words.len()),
            active_rect,
        ) {
            let normalized = normalize_word(&words[index]);
            let suggestions = mnemonic_suggestions(&normalized);
            let no_match = normalized.chars().count() >= 3 && !mnemonic_word_is_valid(&normalized);
            if !suggestions.is_empty() || no_match {
                let screen = ui.ctx().screen_rect();
                let width = 340.0f32.min((screen.width() - 24.0).max(120.0));
                let x = rect
                    .left()
                    .min(screen.right() - width - 12.0)
                    .max(screen.left() + 12.0);
                let y = if rect.bottom() + 180.0 <= screen.bottom() {
                    rect.bottom() + 4.0
                } else {
                    (rect.top() - 180.0).max(screen.top() + 8.0)
                };
                egui::Area::new(active_id.with("popup"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(egui::pos2(x, y))
                    .constrain(true)
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.set_width(width);
                            widgets::muted_label(
                                ui,
                                &format!("Word {} · choose a word · Enter / Tab", index + 1),
                            );
                            if suggestions.is_empty() {
                                ui.colored_label(
                                    widgets::warning(),
                                    "No matching recovery word. Check the spelling.",
                                );
                            }
                            ui.horizontal_wrapped(|ui| {
                                for suggestion in suggestions {
                                    if ui
                                        .button(
                                            egui::RichText::new(suggestion)
                                                .size(14.0)
                                                .color(widgets::accent()),
                                        )
                                        .clicked()
                                    {
                                        words[index] = suggestion.to_owned();
                                        active_word = None;
                                        if index + 1 < words.len() {
                                            ui.memory_mut(|memory| {
                                                memory.request_focus(field_ids.with(index + 1))
                                            });
                                        }
                                    }
                                }
                            });
                        });
                    });
            }
        }
    }
    ui.data_mut(|data| {
        if let Some(index) = active_word {
            data.insert_temp(active_id, index);
        } else {
            data.remove::<usize>(active_id);
        }
    });
}

fn normalized_tokens_from_input(input: &str) -> Vec<String> {
    normalize_mnemonic_words(input)
}

fn normalize_word(word: &str) -> String {
    normalize_mnemonic_words(word)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn mnemonic_suggestions(prefix: &str) -> Vec<&'static str> {
    if prefix.chars().count() < 3 {
        return Vec::new();
    }
    WORDLIST
        .iter()
        .copied()
        .filter(|word| word.starts_with(prefix) && *word != prefix)
        .take(8)
        .collect()
}

fn mnemonic_word_is_valid(word: &str) -> bool {
    WORDLIST.binary_search(&word).is_ok()
}

fn mnemonic_grid_columns(available_width: f32, word_count: usize) -> usize {
    let available_width = widgets::finite_layout_space(available_width, 480.0);
    let preferred = if word_count > 24 { 6 } else { 4 }.min(word_count.max(1));
    let mut columns = preferred.max(1);
    while columns > 1 {
        let spacing = (columns.saturating_sub(1)) as f32 * 8.0;
        let per_column = (available_width - spacing) / columns as f32;
        if per_column >= 118.0 {
            break;
        }
        columns -= 1;
    }
    columns.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonic_sentence_reports_missing_positions() {
        let mut words = empty_words(4);
        words[0] = String::from("alpha");
        words[2] = String::from("gamma");
        let error = mnemonic_sentence_from_words(&words).expect_err("missing positions");
        assert!(error.contains("2"));
        assert!(error.contains("4"));
    }

    #[test]
    fn words_from_sentence_normalizes_spacing() {
        let words = words_from_sentence("  Alpha   beta\nGAMMA  ");
        assert_eq!(words, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn mnemonic_grid_columns_collapse_on_narrow_widths() {
        assert_eq!(mnemonic_grid_columns(720.0, 12), 4);
        assert_eq!(mnemonic_grid_columns(360.0, 12), 2);
        assert_eq!(mnemonic_grid_columns(220.0, 12), 1);
        assert_eq!(mnemonic_grid_columns(900.0, 48), 6);
    }

    #[test]
    fn mnemonic_grid_columns_handle_non_finite_widths() {
        assert_eq!(mnemonic_grid_columns(f32::NAN, 12), 3);
        assert_eq!(mnemonic_grid_columns(f32::INFINITY, 12), 3);
    }

    #[test]
    fn mnemonic_suggestions_start_after_three_letters() {
        assert!(mnemonic_suggestions("ab").is_empty());
        assert_eq!(mnemonic_suggestions("aba"), vec!["abandon"]);
        assert!(mnemonic_suggestions("abandon").is_empty());
        assert!(mnemonic_suggestions("zzz").is_empty());
        assert!(mnemonic_word_is_valid("act"));
        assert!(mnemonic_suggestions("act").contains(&"action"));
    }

    #[test]
    fn pointer_click_accepts_suggestion_after_text_field_loses_focus() {
        for count in SUPPORTED_MNEMONIC_WORD_COUNTS {
            for width in [320.0, 600.0] {
                exercise_suggestion_click_and_keyboard(count, width);
            }
        }
    }

    fn exercise_suggestion_click_and_keyboard(count: usize, width: f32) {
        let ctx = egui::Context::default();
        let mut words = empty_words(count);
        words[0] = "aba".into();
        let frame = |words: &mut Vec<String>, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 400.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        render_word_grid(ui, words, true, "click-regression", false);
                    });
                },
            )
        };
        let text_position = |output: &egui::FullOutput, word: &str| {
            output
                .shapes
                .iter()
                .find_map(|clipped| match &clipped.shape {
                    egui::epaint::Shape::Text(text) if text.galley.text() == word => {
                        Some(text.pos + text.galley.size() / 2.0)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing rendered word {word}"))
        };
        let click_event = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        // Grid/Area first appearances include an invisible sizing pass.
        // Let the normal repaint settle before locating real painted controls.
        frame(&mut words, vec![]);
        let initial = frame(&mut words, vec![]);
        let field = text_position(&initial, "aba");
        frame(
            &mut words,
            vec![egui::Event::PointerMoved(field), click_event(field, true)],
        );
        frame(&mut words, vec![click_event(field, false)]);
        let focused = frame(&mut words, vec![]);
        let suggestion = text_position(&focused, "abandon");
        assert!(suggestion.x >= 0.0 && suggestion.x <= width);
        assert!(suggestion.y >= 0.0 && suggestion.y <= 400.0);
        frame(
            &mut words,
            vec![
                egui::Event::PointerMoved(suggestion),
                click_event(suggestion, true),
            ],
        );
        frame(&mut words, vec![click_event(suggestion, false)]);
        assert_eq!(words[0], "abandon");
        assert!(words[1].is_empty());
        // Acceptance must actually focus the NEXT box, not a same-looking ID
        // in a different Frame/Grid scope. Test the real subsequent typing.
        frame(&mut words, vec![egui::Event::Text("abo".into())]);
        assert_eq!(words[1], "abo");
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut words, vec![key(egui::Key::Enter)]);
        assert_eq!(words[1], "about");
        frame(&mut words, vec![egui::Event::Text("act".into())]);
        frame(&mut words, vec![key(egui::Key::Tab)]);
        assert_eq!(
            words[2], "act",
            "exact valid words must not expand to action"
        );
    }
}
