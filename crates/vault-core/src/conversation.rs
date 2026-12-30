//! What is said on one WebSocket (card T20b; SCR-053, decision 6; SCR-060, decision 9), without the socket, a
//! clock or a thread. A client asks for the changes of its account, and the vault sends `StateChange` and nothing
//! else.
//!
//! The caller does what each [`Reply`] says, and sends what [`Conversation::next`] gives. After a
//! [`Reply::Close`] nothing more goes out.

use inkfold_wire::{
    AccountId, Budget, ClientMessage, Error, PushDisable, PushEnable, State, StateChange, read,
};

/// For one message of a client (SCR-060, decision 9).
const BUDGET: Budget = Budget {
    bytes: 4096,
    items: 2048,
    depth: 2,
};

/// RFC 6455, 7.4.1: "a type of data it cannot accept".
const NOT_ACCEPTED: u16 = 1003;
/// RFC 6455, 7.4.1: a message "that is too big for it to process".
const TOO_BIG: u16 = 1009;
/// RFC 6455, 7.4.1: "an unexpected condition".
const UNEXPECTED: u16 = 1011;

/// The two types that have `/changes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mailbox,
    EncryptedEmail,
}

/// What the caller does next.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Nothing,
    /// Read both states now, not earlier, and give them to [`Conversation::states`], or call
    /// [`Conversation::read_failed`]. Each such reply asks for a read of its own.
    ReadStates,
    /// Close the socket with this code and no reason text.
    Close(u16),
}

/// One socket, and the one account whose changes it may hear of (INV-11). Its size is fixed.
pub struct Conversation {
    account: AccountId,
    mailbox: Topic,
    email: Topic,
    closed: bool,
}

/// One type on this socket. Push is on while the client asks for at least one.
#[derive(Default)]
struct Topic {
    asked: bool,
    /// Goes out with the next message. Never below `sent`.
    waiting: Option<State>,
    /// The last one that went out. It outlives a disable, so that no state ever goes down on this socket.
    sent: Option<State>,
}

impl Topic {
    fn ask(&mut self, asked: bool) {
        self.asked = asked;
        if !asked {
            self.waiting = None;
        }
    }

    /// A read is answered also when it brings nothing new: the client compares.
    fn answer(&mut self, state: State) {
        if self.asked {
            self.waiting = self.waiting.max(self.sent).max(Some(state));
        }
    }

    fn change(&mut self, state: State) {
        if self.asked && Some(state) > self.sent {
            self.waiting = self.waiting.max(Some(state));
        }
    }

    fn take(&mut self) -> Option<State> {
        let state = self.waiting.take();
        self.sent = state.or(self.sent);
        state
    }
}

impl Conversation {
    pub fn new(account: AccountId) -> Self {
        Self {
            account,
            mailbox: Topic::default(),
            email: Topic::default(),
            closed: false,
        }
    }

    /// A whole text message of the client. Behind a close it is not even read.
    pub fn message(&mut self, text: &str) -> Reply {
        if self.closed {
            return Reply::Nothing;
        }
        match read(text.as_bytes(), &mut BUDGET.clone()) {
            Ok(ClientMessage::Enable(PushEnable { data_types })) => {
                let asks = |name: &str| {
                    let names = data_types.as_ref();
                    names.is_none_or(|names| names.iter().any(|asked| asked == name))
                };
                let (mailbox, email) = (asks("Mailbox"), asks("EncryptedEmail"));
                // On before the read: a change between the two would be lost the other way round.
                self.ask(mailbox, email);
                if mailbox || email {
                    Reply::ReadStates
                } else {
                    Reply::Nothing
                }
            }
            Ok(ClientMessage::Disable(PushDisable)) => {
                self.ask(false, false);
                Reply::Nothing
            }
            Err(error) => self.close(code(error)),
        }
    }

    fn ask(&mut self, mailbox: bool, email: bool) {
        self.mailbox.ask(mailbox);
        self.email.ask(email);
    }

    /// With push off, and no message that could turn it on again, nothing goes out any more.
    fn close(&mut self, code: u16) -> Reply {
        self.closed = true;
        self.ask(false, false);
        Reply::Close(code)
    }

    /// The states that one read brought. They answer one enable, for the types that are asked for now.
    pub fn states(&mut self, mailbox: State, email: State) {
        self.mailbox.answer(mailbox);
        self.email.answer(email);
    }

    /// For every read, also one whose answer nobody waits for any more.
    pub fn read_failed(&mut self) -> Reply {
        self.close(UNEXPECTED)
    }

    /// The account has a new state. Calls may come late and in any order.
    pub fn changed(&mut self, kind: Kind, state: State) {
        match kind {
            Kind::Mailbox => self.mailbox.change(state),
            Kind::EncryptedEmail => self.email.change(state),
        }
    }

    /// Takes the message that waits. There is never more than one, and what is taken counts as sent.
    #[must_use]
    pub fn next(&mut self) -> Option<StateChange> {
        StateChange::new(self.account, self.mailbox.take(), self.email.take())
    }
}

fn code(error: Error) -> u16 {
    match error {
        Error::BytesSpent => TOO_BIG,
        _ => NOT_ACCEPTED,
    }
}

#[cfg(test)]
mod tests {
    use inkfold_wire::write;
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;

    const ID: AccountId = AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

    const BOTH: &str = r#"{"@type":"WebSocketPushEnable","dataTypes":null}"#;
    const MAILBOX: &str = r#"{"@type":"WebSocketPushEnable","dataTypes":["Mailbox"]}"#;
    const EMAIL: &str = r#"{"@type":"WebSocketPushEnable","dataTypes":["EncryptedEmail"]}"#;
    const NEITHER: &str = r#"{"@type":"WebSocketPushEnable","dataTypes":[]}"#;
    const DISABLE: &str = r#"{"@type":"WebSocketPushDisable"}"#;

    fn state(number: i64) -> State {
        number.try_into().unwrap()
    }

    /// A socket on which `text` was said, whose read is still out.
    fn after(text: &str) -> Conversation {
        let mut socket = Conversation::new(ID);
        assert_eq!(socket.message(text), Reply::ReadStates, "{text}");
        socket
    }

    fn answer(socket: &mut Conversation, mailbox: i64, email: i64) {
        socket.states(state(mailbox), state(email));
    }

    /// The numbers of the message that waits. Nothing waits behind it.
    fn next(socket: &mut Conversation) -> Option<(Option<i64>, Option<i64>)> {
        let change = socket.next();
        assert_eq!(socket.next(), None);
        change.map(|change| {
            assert_eq!(change.account(), ID);
            (
                change.mailbox().map(State::get),
                change.email().map(State::get),
            )
        })
    }

    #[test]
    fn the_examples_of_the_two_requests() {
        let mut socket =
            after(r#"{"@type":"WebSocketPushEnable","dataTypes":["Mailbox","EncryptedEmail"]}"#);
        answer(&mut socket, 289, 4738);
        let text = write(&socket.next().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(text).unwrap(),
            r#"{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}}"#
        );
        assert_eq!(socket.message(DISABLE), Reply::Nothing);
    }

    #[test]
    fn an_enable_asks_for_the_types_that_it_names() {
        for (types, expected) in [
            ("null", (Some(1), Some(2))),
            (r#"["Mailbox"]"#, (Some(1), None)),
            (r#"["EncryptedEmail"]"#, (None, Some(2))),
            (r#"["EncryptedEmail","Mailbox"]"#, (Some(1), Some(2))),
            (r#"["Mailbox","Mailbox"]"#, (Some(1), None)),
            (r#"["Email","Mailbox","x"]"#, (Some(1), None)),
        ] {
            let text = format!(r#"{{"@type":"WebSocketPushEnable","dataTypes":{types}}}"#);
            let mut socket = after(&text);
            assert_eq!(next(&mut socket), None, "{types}");
            answer(&mut socket, 1, 2);
            assert_eq!(next(&mut socket), Some(expected), "{types}");
        }
    }

    #[test]
    fn an_enable_for_neither_type_turns_push_off() {
        for types in ["[]", r#"["Email"]"#, r#"["mailbox","Thread",""]"#] {
            let text = format!(r#"{{"@type":"WebSocketPushEnable","dataTypes":{types}}}"#);
            let mut socket = after(BOTH);
            socket.changed(Kind::Mailbox, state(5));
            assert_eq!(socket.message(&text), Reply::Nothing, "{types}");
            answer(&mut socket, 6, 6);
            socket.changed(Kind::Mailbox, state(7));
            socket.changed(Kind::EncryptedEmail, state(7));
            assert_eq!(next(&mut socket), None, "{types}");
        }
    }

    #[test]
    fn nothing_goes_out_before_an_enable() {
        let mut socket = Conversation::new(ID);
        socket.changed(Kind::Mailbox, state(1));
        socket.changed(Kind::EncryptedEmail, state(1));
        answer(&mut socket, 1, 1);
        assert_eq!(socket.message(DISABLE), Reply::Nothing);
        assert_eq!(next(&mut socket), None);
    }

    #[test]
    fn a_change_before_the_enable_comes_with_the_read() {
        let mut socket = Conversation::new(ID);
        socket.changed(Kind::Mailbox, state(5));
        assert_eq!(socket.message(BOTH), Reply::ReadStates);
        answer(&mut socket, 5, 1);
        assert_eq!(next(&mut socket), Some((Some(5), Some(1))));
    }

    #[test]
    fn a_change_between_enable_and_read_joins_the_answer() {
        let mut socket = after(BOTH);
        socket.changed(Kind::EncryptedEmail, state(9));
        answer(&mut socket, 3, 8);
        assert_eq!(next(&mut socket), Some((Some(3), Some(9))));
    }

    #[test]
    fn a_change_after_the_read_joins_what_waits_or_goes_alone() {
        let mut socket = after(BOTH);
        answer(&mut socket, 3, 8);
        socket.changed(Kind::Mailbox, state(4));
        assert_eq!(next(&mut socket), Some((Some(4), Some(8))));
        socket.changed(Kind::Mailbox, state(5));
        assert_eq!(next(&mut socket), Some((Some(5), None)));
        socket.changed(Kind::EncryptedEmail, state(9));
        assert_eq!(next(&mut socket), Some((None, Some(9))));
    }

    #[test]
    fn a_read_below_what_was_sent_is_answered_with_what_was_sent() {
        let mut socket = after(BOTH);
        socket.changed(Kind::Mailbox, state(9));
        assert_eq!(next(&mut socket), Some((Some(9), None)));
        answer(&mut socket, 8, 2);
        assert_eq!(next(&mut socket), Some((Some(9), Some(2))));
    }

    #[test]
    fn a_read_without_news_is_answered_and_such_a_change_is_not() {
        let mut socket = after(BOTH);
        answer(&mut socket, 3, 3);
        assert_eq!(next(&mut socket), Some((Some(3), Some(3))));
        for old in [2, 3] {
            socket.changed(Kind::Mailbox, state(old));
            socket.changed(Kind::EncryptedEmail, state(old));
            assert_eq!(next(&mut socket), None);
        }
        assert_eq!(socket.message(BOTH), Reply::ReadStates);
        answer(&mut socket, 3, 3);
        assert_eq!(next(&mut socket), Some((Some(3), Some(3))));
    }

    #[test]
    fn changes_out_of_order_leave_the_highest() {
        let mut socket = after(MAILBOX);
        for number in [5, 7, 6] {
            socket.changed(Kind::Mailbox, state(number));
        }
        assert_eq!(next(&mut socket), Some((Some(7), None)));
    }

    #[test]
    fn two_enables_get_two_answers_in_either_order_of_the_reads() {
        for [first, second] in [[1, 2], [2, 1]] {
            let mut socket = after(BOTH);
            assert_eq!(socket.message(BOTH), Reply::ReadStates);
            answer(&mut socket, first, first);
            assert_eq!(next(&mut socket), Some((Some(first), Some(first))));
            answer(&mut socket, second, second);
            assert_eq!(next(&mut socket), Some((Some(2), Some(2))));
        }
    }

    #[test]
    fn two_answers_join_while_the_first_one_waits() {
        for [first, second] in [[1, 2], [2, 1]] {
            let mut socket = after(BOTH);
            assert_eq!(socket.message(BOTH), Reply::ReadStates);
            answer(&mut socket, first, second);
            answer(&mut socket, second, first);
            assert_eq!(next(&mut socket), Some((Some(2), Some(2))));
        }
    }

    #[test]
    fn a_second_enable_replaces_the_types_of_the_first() {
        // The read of the first is still out.
        let mut socket = after(MAILBOX);
        socket.changed(Kind::Mailbox, state(5));
        assert_eq!(socket.message(EMAIL), Reply::ReadStates);
        assert_eq!(next(&mut socket), None);
        answer(&mut socket, 5, 6);
        assert_eq!(next(&mut socket), Some((None, Some(6))));
        answer(&mut socket, 5, 7);
        assert_eq!(next(&mut socket), Some((None, Some(7))));
        socket.changed(Kind::Mailbox, state(8));
        assert_eq!(next(&mut socket), None);

        // What waits for a type that is still asked for stays.
        let mut socket = after(BOTH);
        answer(&mut socket, 1, 2);
        assert_eq!(socket.message(EMAIL), Reply::ReadStates);
        assert_eq!(next(&mut socket), Some((None, Some(2))));
    }

    #[test]
    fn a_disable_drops_what_waits_and_the_read_that_is_out() {
        for off in [DISABLE, NEITHER] {
            let mut socket = after(BOTH);
            socket.changed(Kind::Mailbox, state(5));
            assert_eq!(socket.message(off), Reply::Nothing);
            assert_eq!(socket.message(off), Reply::Nothing);
            assert_eq!(next(&mut socket), None);
            answer(&mut socket, 5, 5);
            socket.changed(Kind::EncryptedEmail, state(6));
            assert_eq!(next(&mut socket), None);

            assert_eq!(socket.message(BOTH), Reply::ReadStates);
            assert_eq!(next(&mut socket), None);
            answer(&mut socket, 5, 6);
            assert_eq!(next(&mut socket), Some((Some(5), Some(6))));
        }
    }

    #[test]
    fn the_last_sent_states_outlive_a_disable() {
        let mut socket = after(BOTH);
        answer(&mut socket, 9, 9);
        assert_eq!(next(&mut socket), Some((Some(9), Some(9))));
        assert_eq!(socket.message(DISABLE), Reply::Nothing);
        assert_eq!(socket.message(BOTH), Reply::ReadStates);
        socket.changed(Kind::Mailbox, state(8));
        assert_eq!(next(&mut socket), None);
        answer(&mut socket, 8, 10);
        assert_eq!(next(&mut socket), Some((Some(9), Some(10))));
    }

    #[test]
    fn a_failed_read_closes() {
        // Also when nobody waits for the read any more.
        for text in [BOTH, DISABLE] {
            let mut socket = after(BOTH);
            assert_ne!(socket.message(text), Reply::Close(1011));
            assert_eq!(socket.read_failed(), Reply::Close(1011), "{text}");
        }
    }

    #[test]
    fn nothing_goes_out_after_a_close() {
        let too_long = format!("{BOTH:4097}");
        let closes: [(u16, &dyn Fn(&mut Conversation) -> Reply); 3] = [
            (1003, &|socket| socket.message("{}")),
            (1009, &|socket| socket.message(&too_long)),
            (1011, &Conversation::read_failed),
        ];
        for (code, close) in closes {
            let mut socket = after(BOTH);
            answer(&mut socket, 1, 1);
            assert_eq!(close(&mut socket), Reply::Close(code));
            // What waited is gone.
            assert_eq!(next(&mut socket), None, "{code}");
            // Neither a change, a read that was out, nor another enable brings anything.
            socket.changed(Kind::Mailbox, state(2));
            answer(&mut socket, 2, 2);
            assert_eq!(next(&mut socket), None, "{code}");
            for text in [BOTH, DISABLE, "{}", &too_long] {
                assert_eq!(socket.message(text), Reply::Nothing, "{code}");
            }
            socket.changed(Kind::EncryptedEmail, state(3));
            answer(&mut socket, 3, 3);
            assert_eq!(next(&mut socket), None, "{code}");
        }
    }

    #[test]
    fn every_other_message_closes_with_1003() {
        for text in [
            "",
            "The quick brown fox",
            "{}",
            r#"{"@type":"WebSocketPushEnable"}"#,
            r#"{"@type":"WebSocketPushEnable","dataTypes":[1]}"#,
            r#"{"@type":"WebSocketPushEnable","dataTypes":[["Mailbox"]]}"#,
            r#"{"@type":"WebSocketPushEnable","dataTypes":null,"pushState":"aaa"}"#,
            r#"{"@type":"WebSocketPushDisable","@type":"WebSocketPushDisable"}"#,
            r#"{"@type":"Request","using":[],"methodCalls":[]}"#,
        ] {
            let reply = Conversation::new(ID).message(text);
            assert_eq!(reply, Reply::Close(1003), "{text}");
        }
    }

    #[test]
    fn inv_5_a_message_has_at_most_4096_bytes() {
        // White space behind the value counts too.
        assert_eq!(
            Conversation::new(ID).message(&format!("{BOTH:4096}")),
            Reply::ReadStates
        );
        for text in [BOTH, "x"] {
            let reply = Conversation::new(ID).message(&format!("{text:4097}"));
            assert_eq!(reply, Reply::Close(1009));
        }
    }

    /// 2,048 items need 4,097 bytes, `[0,0,…]`, so no message gets as far as this limit. It is tested with more
    /// bytes than a message may have.
    #[test]
    fn inv_5_a_message_has_at_most_2048_items_and_2_levels() {
        let error = |text: &str| {
            let mut budget = Budget {
                bytes: 1 << 20,
                ..BUDGET
            };
            read::<ClientMessage>(text.as_bytes(), &mut budget).err()
        };
        // Two of the items are the members of the object.
        let names = |count| {
            let names = vec![r#""""#; count].join(",");
            format!(r#"{{"@type":"WebSocketPushEnable","dataTypes":[{names}]}}"#)
        };
        assert_eq!(error(&names(2046)), None);
        assert_eq!(error(&names(2047)), Some(Error::ItemsSpent));

        let nested = r#"{"@type":"WebSocketPushEnable","dataTypes":[[]]}"#;
        assert_eq!(error(MAILBOX), None);
        assert_eq!(error(nested), Some(Error::DepthSpent));
    }

    #[test]
    fn only_too_many_bytes_are_1009() {
        for error in [
            Error::ItemsSpent,
            Error::DepthSpent,
            Error::DuplicateKey,
            Error::Malformed,
            Error::WrongShape,
            Error::Unwritable,
        ] {
            assert_eq!(code(error), 1003, "{error}");
        }
        assert_eq!(code(Error::BytesSpent), 1009);
    }

    #[test]
    fn a_reply_shows_no_text_of_the_message() {
        for text in [
            r#"{"@type":"MARKER"}"#,
            r#"{"@type":"WebSocketPushEnable","dataTypes":"MARKER"}"#,
            r#"{"@type":"WebSocketPushEnable","dataTypes":["MARKER"]}"#,
        ] {
            let reply = Conversation::new(ID).message(text);
            assert!(!format!("{reply:?}").contains("MARKER"), "{text}");
        }
    }

    /// Whatever a client does, a socket owns nothing on the heap.
    #[test]
    fn a_conversation_has_a_fixed_size() {
        assert!(!std::mem::needs_drop::<Conversation>());
    }

    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// Whether `Mailbox` and `EncryptedEmail` are asked for.
        Enable([bool; 2]),
        Disable,
        /// A type of the account gets a higher state. The signal of it comes later.
        Commit(usize, i64),
        /// One of the signals that are on their way arrives.
        Signal(usize),
        /// A read that was asked for looks at the states.
        Look,
        /// One of the reads that have looked comes back.
        Return(usize),
        Next,
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            any::<[bool; 2]>().prop_map(Step::Enable),
            Just(Step::Disable),
            (0..2_usize, 1..4_i64).prop_map(|(kind, more)| Step::Commit(kind, more)),
            any::<usize>().prop_map(Step::Signal),
            Just(Step::Look),
            any::<usize>().prop_map(Step::Return),
            Just(Step::Next),
        ]
    }

    /// Takes any one out of the list.
    fn pick<T>(list: &mut Vec<T>, at: usize) -> Option<T> {
        (!list.is_empty()).then(|| list.swap_remove(at % list.len()))
    }

    /// The account, the ways to the socket, and a plain model that keeps lists of all that happened.
    struct World {
        socket: Conversation,
        newest: [i64; 2],
        signals: Vec<(usize, i64)>,
        asked_reads: usize,
        reads: Vec<[i64; 2]>,
        asked: [bool; 2],
        /// What has to go out, and has not yet.
        owed: [Vec<i64>; 2],
        sent: [Vec<i64>; 2],
    }

    impl World {
        fn new() -> Self {
            Self {
                socket: Conversation::new(ID),
                newest: [0; 2],
                signals: Vec::new(),
                asked_reads: 0,
                reads: Vec::new(),
                asked: [false; 2],
                owed: Default::default(),
                sent: Default::default(),
            }
        }

        fn ask(&mut self, asked: [bool; 2]) {
            self.asked = asked;
            for (owed, asked) in self.owed.iter_mut().zip(asked) {
                if !asked {
                    owed.clear();
                }
            }
        }

        fn run(&mut self, step: Step) {
            match step {
                Step::Enable(asked) => {
                    let text = match asked {
                        [true, true] => BOTH,
                        [true, false] => MAILBOX,
                        [false, true] => EMAIL,
                        [false, false] => NEITHER,
                    };
                    let reads = asked.contains(&true);
                    let expected = if reads {
                        Reply::ReadStates
                    } else {
                        Reply::Nothing
                    };
                    assert_eq!(self.socket.message(text), expected);
                    self.asked_reads += usize::from(reads);
                    self.ask(asked);
                }
                Step::Disable => {
                    assert_eq!(self.socket.message(DISABLE), Reply::Nothing);
                    self.ask([false; 2]);
                }
                Step::Commit(kind, more) => {
                    self.newest[kind] += more;
                    self.signals.push((kind, self.newest[kind]));
                }
                Step::Signal(at) => {
                    if let Some((kind, number)) = pick(&mut self.signals, at) {
                        let name = [Kind::Mailbox, Kind::EncryptedEmail][kind];
                        self.socket.changed(name, state(number));
                        if self.asked[kind] && self.sent[kind].iter().all(|&sent| sent < number) {
                            self.owed[kind].push(number);
                        }
                    }
                }
                Step::Look => {
                    if self.asked_reads > 0 {
                        self.asked_reads -= 1;
                        self.reads.push(self.newest);
                    }
                }
                Step::Return(at) => {
                    if let Some(states) = pick(&mut self.reads, at) {
                        answer(&mut self.socket, states[0], states[1]);
                        for (kind, number) in states.into_iter().enumerate() {
                            if self.asked[kind] {
                                self.owed[kind].push(number);
                            }
                        }
                    }
                }
                Step::Next => self.next(),
            }
        }

        fn next(&mut self) {
            // This checks too that nothing waits behind it.
            let (mailbox, email) = next(&mut self.socket).unwrap_or_default();
            for (kind, number) in [mailbox, email].into_iter().enumerate() {
                let highest = self.owed[kind].iter().chain(&self.sent[kind]).max();
                let expected = highest.filter(|_| !self.owed[kind].is_empty());
                assert_eq!(number.as_ref(), expected);
                if let Some(number) = number {
                    assert!(self.asked[kind]);
                    assert!(self.sent[kind].last().is_none_or(|&last| last <= number));
                    self.sent[kind].push(number);
                }
                self.owed[kind].clear();
            }
        }

        /// All that is on its way arrives.
        fn settle(&mut self) {
            while self.asked_reads > 0 {
                self.run(Step::Look);
            }
            while !self.reads.is_empty() {
                self.run(Step::Return(0));
            }
            while !self.signals.is_empty() {
                self.run(Step::Signal(0));
            }
            self.next();
        }
    }

    proptest! {
        #[test]
        fn the_client_ends_with_the_newest_state_of_each_type_it_asks_for(
            steps in vec(step(), 0..60),
        ) {
            let mut world = World::new();
            for step in steps {
                world.run(step);
            }
            world.settle();
            for kind in 0..2 {
                if world.asked[kind] {
                    prop_assert_eq!(world.sent[kind].last(), Some(&world.newest[kind]));
                }
            }
        }
    }
}
