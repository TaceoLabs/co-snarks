mod field_share {
    use ark_ff::Field;
    use ark_std::{UniformRand, Zero};
    use itertools::{izip, Itertools};
    use mpc_core::{
        gadgets::poseidon2::Poseidon2,
        protocols::shamir::{self, arithmetic, dealing, ShamirPreprocessing, ShamirState},
    };
    use mpc_net::{local::LocalNetwork, Network};
    use rand::thread_rng;
    use std::{str::FromStr, sync::mpsc};

    fn shamir_add_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let x = ark_bn254::Fr::rand(&mut rng);
        let y = ark_bn254::Fr::rand(&mut rng);
        let x_shares = shamir::share_field_element(x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_field_element(y, threshold, num_parties, &mut rng);
        let should_result = x + y;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, x, y) in izip!(tx, x_shares, y_shares) {
            std::thread::spawn(move || tx.send(arithmetic::add(x, y)));
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_element(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_add() {
        shamir_add_inner(3, 1);
        shamir_add_inner(10, 4);
    }

    fn shamir_sub_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let x = ark_bn254::Fr::rand(&mut rng);
        let y = ark_bn254::Fr::rand(&mut rng);
        let x_shares = shamir::share_field_element(x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_field_element(y, threshold, num_parties, &mut rng);
        let should_result = x - y;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, x, y) in izip!(tx, x_shares, y_shares) {
            std::thread::spawn(move || tx.send(arithmetic::sub(x, y)));
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_element(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_sub() {
        shamir_sub_inner(3, 1);
        shamir_sub_inner(10, 4);
    }

    fn shamir_mul2_then_add_inner(num_parties: usize, threshold: usize) {
        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let x = ark_bn254::Fr::rand(&mut rng);
        let y = ark_bn254::Fr::rand(&mut rng);
        let x_shares = shamir::share_field_element(x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_field_element(y, threshold, num_parties, &mut rng);
        let should_result = ((x * y) * y) + x;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x, y) in izip!(nets, tx, x_shares, y_shares) {
            std::thread::spawn(move || {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, 2, &net)
                    .unwrap()
                    .into();
                let mul = arithmetic::mul(x, y, &net, &mut state).unwrap();
                let mul = arithmetic::mul(mul, y, &net, &mut state).unwrap();
                tx.send(arithmetic::add(mul, x))
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_element(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_mul2_then_add() {
        shamir_mul2_then_add_inner(3, 1);
        shamir_mul2_then_add_inner(10, 4);
    }

    fn shamir_mul_vec_bn_inner(num_parties: usize, threshold: usize) {
        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let x = [
            ark_bn254::Fr::from_str(
                "13839525561076761625780930844889299788193703994911163378019280196128582690055",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "19302971480864839163158232064620707211435225928426123775531639309944891593977",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "8048717310762513532550620831072439583505607813129662608591015555880153427210",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "2585271390974436123003027749932103593962191064365118925254473311197989280023",
            )
            .unwrap(),
        ];
        let y = [
            ark_bn254::Fr::from_str(
                "2688648969035332064113669477511029957484512453056743431884706385750388613065",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "13632770404954969699480437686769008635735921498648460325387842712839596176806",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "19199593902803943133889170931116903997086625101975591190159463567024116566625",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "8255472466884305547009533395117607586789669747151273739964395707537515634749",
            )
            .unwrap(),
        ];
        let should_result = vec![
            ark_bn254::Fr::from_str(
                "14012338922664984944451142760937475581748095944353358534203030914664561190462",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "4297594441150501195973997511775989720904927516253689527653694984160382713321",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "7875903949174289914141782934879682497141865775307179984684659764891697566272",
            )
            .unwrap(),
            ark_bn254::Fr::from_str(
                "6646526994769136778802685410292764833027657364709823469005920616147071273574",
            )
            .unwrap(),
        ];

        let x_shares = shamir::share_field_elements(&x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_field_elements(&y, threshold, num_parties, &mut rng);

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x, y) in izip!(nets, tx, x_shares, y_shares) {
            std::thread::spawn(move || {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, x.len(), &net)
                    .unwrap()
                    .into();
                let mul = arithmetic::mul_vec(&x, &y, &net, &mut state).unwrap();
                tx.send(mul)
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_elements(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_mul_vec_bn() {
        shamir_mul_vec_bn_inner(3, 1);
        shamir_mul_vec_bn_inner(10, 4);
    }

    /// Runs `f` for all parties and returns their results.
    fn run_parties<I: Send + 'static, O: Send + 'static>(
        inputs: Vec<I>,
        f: impl Fn(I, &LocalNetwork) -> O + Send + Sync + Copy + 'static,
    ) -> Vec<O> {
        let nets = LocalNetwork::new(inputs.len());
        let handles = izip!(nets, inputs)
            .map(|(net, input)| std::thread::spawn(move || f(input, &net)))
            .collect_vec();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    }

    // Only half of the required pairs are preprocessed to also test refilling the buffer.
    // With len >= 4096 the double shares are generated and the degree is reduced with multiple threads.
    fn shamir_mul_vec_inner(num_parties: usize, threshold: usize, len: usize) {
        let mut rng = thread_rng();
        let x = (0..len)
            .map(|_| ark_bn254::Fr::rand(&mut rng))
            .collect::<Vec<_>>();
        let y = (0..len)
            .map(|_| ark_bn254::Fr::rand(&mut rng))
            .collect::<Vec<_>>();
        let should_result = izip!(&x, &y).map(|(x, y)| (x * y) * y).collect::<Vec<_>>();

        let x_shares = shamir::share_field_elements(&x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_field_elements(&y, threshold, num_parties, &mut rng);

        let results = run_parties(izip!(x_shares, y_shares).collect(), move |(x, y), net| {
            let mut state = ShamirPreprocessing::new(num_parties, threshold, len, net)
                .unwrap()
                .into();
            let mul = arithmetic::mul_vec(&x, &y, net, &mut state).unwrap();
            arithmetic::mul_vec(&mul, &y, net, &mut state).unwrap()
        });

        // The result must be a sharing of degree `threshold`, so any threshold + 1 parties can reconstruct
        for first in 0..num_parties - threshold {
            let parties = (first + 1..=first + threshold + 1).collect_vec();
            let is_result = shamir::combine_field_elements(
                &results[first..=first + threshold],
                &parties,
                threshold,
            )
            .unwrap();
            assert_eq!(is_result, should_result);
        }
    }

    #[test]
    fn shamir_mul_vec() {
        shamir_mul_vec_inner(3, 1, 1);
        shamir_mul_vec_inner(10, 4, 1);
    }

    #[test]
    fn shamir_mul_vec_large() {
        for (n, t) in [(3, 1), (4, 1), (5, 2), (10, 4), (10, 2)] {
            shamir_mul_vec_inner(n, t, 5000);
        }
    }

    // Large enough to open with multiple threads (mul_open_vec and open_vec)
    #[test]
    fn shamir_inv_vec_open_large() {
        const LEN: usize = 5000;
        for (num_parties, threshold) in [(3, 1), (5, 2)] {
            let mut rng = thread_rng();
            let x = (0..LEN)
                .map(|_| ark_bn254::Fr::rand(&mut rng))
                .collect::<Vec<_>>();
            let should_result = x.iter().map(|x| x.inverse().unwrap()).collect::<Vec<_>>();
            let x_shares = shamir::share_field_elements(&x, threshold, num_parties, &mut rng);

            let results = run_parties(x_shares, move |x, net| {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, LEN, net)
                    .unwrap()
                    .into();
                let inv = arithmetic::inv_vec(&x, net, &mut state).unwrap();
                arithmetic::open_vec(&inv, net, &mut state).unwrap()
            });
            for is_result in results {
                assert_eq!(is_result, should_result);
            }
        }
    }

    #[test]
    fn shamir_mul_add_open_vec() {
        const LEN: usize = 10;
        for (num_parties, threshold) in [(3, 1), (4, 1), (5, 2)] {
            let mut rng = thread_rng();
            let [x, y, z] = [(); 3].map(|_| {
                (0..LEN)
                    .map(|_| ark_bn254::Fr::rand(&mut rng))
                    .collect_vec()
            });
            let should_result = izip!(&x, &y, &z).map(|(x, y, z)| x * y + z).collect_vec();
            let [x, y, z] = [x, y, z]
                .map(|v| shamir::share_field_elements(&v, threshold, num_parties, &mut rng));

            let results = run_parties(izip!(x, y, z).collect(), move |(x, y, z), net| {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, LEN, net)
                    .unwrap()
                    .into();
                arithmetic::mul_add_open_vec(&x, &y, &z, net, &mut state).unwrap()
            });
            for is_result in results {
                assert_eq!(is_result, should_result);
            }
        }
    }

    // An exact reservation is generated by `reserve` and consumed completely, without a
    // refill on demand, also across several reservations
    #[test]
    fn shamir_reserve_pairs() {
        const LEN: usize = 10;
        for (num_parties, threshold) in [(3, 1), (4, 1), (5, 2)] {
            let batch = num_parties - threshold;
            let mut rng = thread_rng();
            let x = (0..LEN)
                .map(|_| ark_bn254::Fr::rand(&mut rng))
                .collect_vec();
            let should_result = x.iter().map(|x| x.square().square()).collect_vec();
            let x_shares = shamir::share_field_elements(&x, threshold, num_parties, &mut rng);

            let results = run_parties(x_shares, move |x, net| {
                let mut state: shamir::ShamirState<_> =
                    ShamirPreprocessing::new(num_parties, threshold, 0, net)
                        .unwrap()
                        .into();
                assert_eq!(state.pairs_available(), 0);
                state.reserve(net, LEN).unwrap();
                assert!((LEN..LEN + batch).contains(&state.pairs_available()));
                let sq = arithmetic::mul_vec(&x, &x, net, &mut state).unwrap();
                assert_eq!(state.pairs_used(), LEN);
                assert!(state.pairs_available() < batch);
                state.reserve(net, LEN).unwrap();
                assert!((LEN..LEN + batch).contains(&state.pairs_available()));
                let res = arithmetic::mul_open_vec(&sq, &sq, net, &mut state).unwrap();
                assert_eq!(state.pairs_used(), 2 * LEN);
                assert_eq!(state.reserved(), state.pairs_used());
                assert!(state.pairs_available() < batch);
                res
            });
            for is_result in results {
                assert_eq!(is_result, should_result);
            }
        }
    }

    const CONFIGS: [(usize, usize); 3] = [(3, 1), (4, 1), (5, 2)];

    /// Asserts that `shares` (per party) are sharings of degree `threshold` of `expected`.
    fn assert_shared(
        shares: &[Vec<shamir::ShamirPrimeFieldShare<ark_bn254::Fr>>],
        threshold: usize,
        expected: &[ark_bn254::Fr],
    ) {
        let num_parties = shares.len();
        for first in 0..num_parties - threshold {
            let parties = (first + 1..=first + threshold + 1).collect_vec();
            let is_result = shamir::combine_field_elements(
                &shares[first..=first + threshold],
                &parties,
                threshold,
            )
            .unwrap();
            assert_eq!(is_result, expected);
        }
    }

    fn random_values(len: usize) -> Vec<ark_bn254::Fr> {
        let mut rng = thread_rng();
        (0..len).map(|_| ark_bn254::Fr::rand(&mut rng)).collect()
    }

    // Several times, to also test that both ends of the streams stay in step
    #[test]
    fn shamir_deal() {
        const LEN: usize = 10;
        for (num_parties, threshold) in CONFIGS {
            let dealers = (0..num_parties).rev().step_by(2).collect_vec();
            let values = (0..num_parties).map(|_| random_values(LEN)).collect_vec();
            let should_result = dealers.iter().map(|d| values[*d].clone()).collect_vec();

            let results = run_parties(values, move |values, net| {
                let dealers = (0..num_parties).rev().step_by(2).collect_vec();
                let mut state: ShamirState<_> =
                    ShamirPreprocessing::new(num_parties, threshold, 0, net)
                        .unwrap()
                        .into();
                let first = dealing::deal(&dealers, Some(&values), LEN, net, &mut state).unwrap();
                // The halves on their own: two dealings in the same round
                let dealing = state.dealing();
                let [sent, also_sent] = [(); 2].map(|_| {
                    dealing
                        .deal_send(&dealers, Some(&values[..]), LEN, net)
                        .unwrap()
                });
                let second = dealing.deal_receive(&dealers, sent, net).unwrap();
                let third = dealing.deal_receive(&dealers, also_sent, net).unwrap();
                assert_ne!(second, third);
                let second = second
                    .into_iter()
                    .map(shamir::ShamirPrimeFieldShare::convert_vec_rev)
                    .collect_vec();
                assert_ne!(first, second);
                assert_eq!(state.pairs_used(), 0);
                (first, second)
            });
            for (i, expected) in should_result.iter().enumerate() {
                let first = results.iter().map(|r| r.0[i].clone()).collect_vec();
                let second = results.iter().map(|r| r.1[i].clone()).collect_vec();
                assert_shared(&first, threshold, expected);
                assert_shared(&second, threshold, expected);
            }
        }
    }

    #[test]
    fn shamir_deal_sum() {
        const LEN: usize = 10;
        for (num_parties, threshold) in CONFIGS {
            let values = (0..num_parties).map(|_| random_values(LEN)).collect_vec();
            let should_result = (0..LEN)
                .map(|i| values[..=threshold].iter().map(|v| v[i]).sum())
                .collect_vec();

            let results = run_parties(values, move |values, net| {
                let dealers = (0..=threshold).collect_vec();
                let mut state = ShamirPreprocessing::new(num_parties, threshold, 0, net)
                    .unwrap()
                    .into();
                // Parties which do not deal do not need values
                let values = dealers.contains(&net.id()).then_some(&values[..]);
                dealing::deal_sum(&dealers, values, LEN, net, &mut state).unwrap()
            });
            assert_shared(&results, threshold, &should_result);
        }
    }

    #[test]
    fn shamir_degree_reduce_by_dealing() {
        const LEN: usize = 10;
        for (num_parties, threshold) in CONFIGS {
            let mut rng = thread_rng();
            let (x, y) = (random_values(LEN), random_values(LEN));
            let should_result = izip!(&x, &y).map(|(x, y)| x * y * y).collect_vec();
            let x_shares = shamir::share_field_elements(&x, threshold, num_parties, &mut rng);
            let y_shares = shamir::share_field_elements(&y, threshold, num_parties, &mut rng);

            let results = run_parties(izip!(x_shares, y_shares).collect(), move |(x, y), net| {
                let mut state: ShamirState<_> =
                    ShamirPreprocessing::new(num_parties, threshold, 0, net)
                        .unwrap()
                        .into();
                let mul = arithmetic::local_mul_vec(&x, &y);
                let mul = dealing::degree_reduce_by_dealing(&mul, net, &mut state).unwrap();
                let mul = arithmetic::local_mul_vec(&mul, &y);
                let mul = dealing::degree_reduce_by_dealing(&mul, net, &mut state).unwrap();
                assert_eq!(state.pairs_used(), 0);
                mul
            });
            assert_shared(&results, threshold, &should_result);
        }
    }

    // Moves each summand of an additive sharing among the first t + 1 parties to another
    // party, one after the other
    #[test]
    fn shamir_hand_over() {
        const LEN: usize = 10;
        for (num_parties, threshold) in CONFIGS {
            let values = (0..num_parties).map(|_| random_values(LEN)).collect_vec();
            let should_result = (0..LEN)
                .map(|i| values[..=threshold].iter().map(|v| v[i]).sum())
                .collect_vec();

            let results = run_parties(values, move |values, net| {
                let id = net.id();
                let mut state: ShamirState<ark_bn254::Fr> =
                    ShamirPreprocessing::new(num_parties, threshold, 0, net)
                        .unwrap()
                        .into();
                let mut holders = (0..=threshold).collect_vec();
                let mut summand = holders.contains(&id).then_some(values);
                for _ in 0..=threshold {
                    let leaving = holders.remove(0);
                    let entering = (leaving + threshold + 1) % num_parties;
                    let piece = state
                        .dealing()
                        .hand_over(leaving, entering, &holders, summand.as_deref(), LEN, net)
                        .unwrap();
                    if id == leaving {
                        summand = None;
                    }
                    if let Some(piece) = piece {
                        let summand = summand.get_or_insert_with(|| vec![Zero::zero(); LEN]);
                        izip!(summand.iter_mut(), piece).for_each(|(s, p)| *s += p);
                    }
                    holders.push(entering);
                }
                assert_eq!(summand.is_some(), holders.contains(&id));
                dealing::deal_sum(&holders, summand.as_deref(), LEN, net, &mut state).unwrap()
            });
            assert_shared(&results, threshold, &should_result);
        }
    }

    fn shamir_neg_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let x = ark_bn254::Fr::rand(&mut rng);
        let x_shares = shamir::share_field_element(x, threshold, num_parties, &mut rng);
        let should_result = -x;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, x) in izip!(tx, x_shares) {
            std::thread::spawn(move || tx.send(arithmetic::neg(x)));
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_element(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_neg() {
        shamir_neg_inner(3, 1);
        shamir_neg_inner(10, 4);
    }

    fn shamir_inv_inner(num_parties: usize, threshold: usize) {
        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let mut x = ark_bn254::Fr::rand(&mut rng);
        while x.is_zero() {
            x = ark_bn254::Fr::rand(&mut rng);
        }
        let x_shares = shamir::share_field_element(x, threshold, num_parties, &mut rng);
        let should_result = x.inverse().unwrap();

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x) in izip!(nets, tx, x_shares) {
            std::thread::spawn(move || {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, 1, &net)
                    .unwrap()
                    .into();
                tx.send(arithmetic::inv(x, &net, &mut state).unwrap())
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_element(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_inv() {
        shamir_inv_inner(3, 1);
        shamir_inv_inner(10, 4);
    }

    fn shamir_poseidon2_gadget_kat1_inner(num_parties: usize, threshold: usize) {
        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let input = [
            ark_bn254::Fr::from(0),
            ark_bn254::Fr::from(1),
            ark_bn254::Fr::from(2),
            ark_bn254::Fr::from(3),
        ];

        let input_shares = shamir::share_field_elements(&input, threshold, num_parties, &mut rng);

        let expected = [
            mpc_core::gadgets::field_from_hex_string(
                "0x01bd538c2ee014ed5141b29e9ae240bf8db3fe5b9a38629a9647cf8d76c01737",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x239b62e7db98aa3a2a8f6a0d2fa1709e7a35959aa6c7034814d9daa90cbac662",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x04cbb44c61d928ed06808456bf758cbf0c18d1e15a7b6dbc8245fa7515d5e3cb",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x2e11c5cff2a22c64d01304b778d78f6998eff1ab73163a35603f54794c30847a",
            )
            .unwrap(),
        ];

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x) in izip!(nets, tx, input_shares) {
            std::thread::spawn(move || {
                let poseidon = Poseidon2::<_, 4, 5>::default();
                let mut state = ShamirPreprocessing::new(
                    num_parties,
                    threshold,
                    poseidon.rand_required(1, false),
                    &net,
                )
                .unwrap()
                .into();
                let output = poseidon
                    .shamir_permutation(x.as_slice().try_into().unwrap(), &net, &mut state)
                    .unwrap()
                    .to_vec();

                tx.send(output)
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_elements(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, expected);
    }

    #[test]
    fn shamir_poseidon2_gadget_kat1() {
        shamir_poseidon2_gadget_kat1_inner(3, 1);
        shamir_poseidon2_gadget_kat1_inner(10, 4);
    }

    fn shamir_poseidon2_gadget_kat1_precomp_inner(num_parties: usize, threshold: usize) {
        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let input = [
            ark_bn254::Fr::from(0),
            ark_bn254::Fr::from(1),
            ark_bn254::Fr::from(2),
            ark_bn254::Fr::from(3),
        ];

        let input_shares = shamir::share_field_elements(&input, threshold, num_parties, &mut rng);

        let expected = [
            mpc_core::gadgets::field_from_hex_string(
                "0x01bd538c2ee014ed5141b29e9ae240bf8db3fe5b9a38629a9647cf8d76c01737",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x239b62e7db98aa3a2a8f6a0d2fa1709e7a35959aa6c7034814d9daa90cbac662",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x04cbb44c61d928ed06808456bf758cbf0c18d1e15a7b6dbc8245fa7515d5e3cb",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x2e11c5cff2a22c64d01304b778d78f6998eff1ab73163a35603f54794c30847a",
            )
            .unwrap(),
        ];

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x) in izip!(nets, tx, input_shares) {
            std::thread::spawn(move || {
                let poseidon = Poseidon2::<_, 4, 5>::default();
                let mut state = ShamirPreprocessing::new(
                    num_parties,
                    threshold,
                    poseidon.rand_required(1, true),
                    &net,
                )
                .unwrap()
                .into();
                let mut precomp = poseidon.precompute_shamir(1, &net, &mut state).unwrap();
                let output = poseidon
                    .shamir_permutation_with_precomputation(
                        x.as_slice().try_into().unwrap(),
                        &mut precomp,
                        &net,
                        &mut state,
                    )
                    .unwrap()
                    .to_vec();

                tx.send(output)
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_elements(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, expected);
    }

    #[test]
    fn shamir_poseidon2_gadget_kat1_precomp() {
        shamir_poseidon2_gadget_kat1_precomp_inner(3, 1);
        shamir_poseidon2_gadget_kat1_precomp_inner(10, 4);
    }

    fn shamir_poseidon2_gadget_kat1_precomp_packed_inner(num_parties: usize, threshold: usize) {
        const NUM_POSEIDON: usize = 10;

        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let mut input = vec![ark_bn254::Fr::default(); NUM_POSEIDON * 4];
        for input in input.as_chunks_mut::<4>().0 {
            input[0] = ark_bn254::Fr::from(0);
            input[1] = ark_bn254::Fr::from(1);
            input[2] = ark_bn254::Fr::from(2);
            input[3] = ark_bn254::Fr::from(3);
        }

        let input_shares = shamir::share_field_elements(&input, threshold, num_parties, &mut rng);

        let expected = [
            mpc_core::gadgets::field_from_hex_string(
                "0x01bd538c2ee014ed5141b29e9ae240bf8db3fe5b9a38629a9647cf8d76c01737",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x239b62e7db98aa3a2a8f6a0d2fa1709e7a35959aa6c7034814d9daa90cbac662",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x04cbb44c61d928ed06808456bf758cbf0c18d1e15a7b6dbc8245fa7515d5e3cb",
            )
            .unwrap(),
            mpc_core::gadgets::field_from_hex_string(
                "0x2e11c5cff2a22c64d01304b778d78f6998eff1ab73163a35603f54794c30847a",
            )
            .unwrap(),
        ];

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x) in izip!(nets, tx, input_shares) {
            std::thread::spawn(move || {
                let poseidon = Poseidon2::<_, 4, 5>::default();
                let mut state = ShamirPreprocessing::new(
                    num_parties,
                    threshold,
                    poseidon.rand_required(NUM_POSEIDON, true),
                    &net,
                )
                .unwrap()
                .into();
                let mut precomp = poseidon
                    .precompute_shamir(NUM_POSEIDON, &net, &mut state)
                    .unwrap();
                let output = poseidon
                    .shamir_permutation_with_precomputation_packed(
                        &x,
                        &mut precomp,
                        &net,
                        &mut state,
                    )
                    .unwrap()
                    .to_vec();

                tx.send(output)
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_elements(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        for r in is_result.as_chunks::<4>().0 {
            assert_eq!(r, &expected);
        }
    }

    #[test]
    fn shamir_poseidon2_gadget_kat1_precomp_packed() {
        shamir_poseidon2_gadget_kat1_precomp_packed_inner(3, 1);
        shamir_poseidon2_gadget_kat1_precomp_packed_inner(10, 4);
    }

    fn shamir_poseidon2_merkle_tree_inner(num_parties: usize, threshold: usize) {
        const NUM_LEAVES: usize = 4usize.pow(3);

        let nets = LocalNetwork::new(num_parties);
        let mut rng = thread_rng();
        let input = (0..NUM_LEAVES)
            .map(|_| ark_bn254::Fr::rand(&mut rng))
            .collect_vec();

        let input_shares = shamir::share_field_elements(&input, threshold, num_parties, &mut rng);

        let poseidon2 = Poseidon2::<ark_bn254::Fr, 4, 5>::default();
        let expected1 = poseidon2.merkle_tree_sponge::<2>(input.clone());
        let expected2 = poseidon2.merkle_tree_compression::<4>(input);
        let expected = [expected1, expected2];

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (net, tx, x) in izip!(nets, tx, input_shares) {
            std::thread::spawn(move || {
                let mut state = ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                    .unwrap()
                    .into();

                let poseidon = Poseidon2::<_, 4, 5>::default();
                let output1 = poseidon
                    .merkle_tree_sponge_shamir::<2, _>(x.clone(), &net, &mut state)
                    .unwrap();
                let output2 = poseidon
                    .merkle_tree_compression_shamir::<4, _>(x, &net, &mut state)
                    .unwrap();
                let output = vec![output1, output2];

                tx.send(output)
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_field_elements(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, expected);
    }

    #[test]
    fn shamir_poseidon2_merkle_tree() {
        shamir_poseidon2_merkle_tree_inner(3, 1);
        shamir_poseidon2_merkle_tree_inner(10, 4);
    }
}

mod curve_share {
    use std::sync::mpsc;

    use ark_ff::UniformRand;
    use itertools::{izip, Itertools};
    use mpc_core::protocols::shamir::{self, pointshare, ShamirPreprocessing, ShamirState};
    use mpc_net::local::LocalNetwork;
    use rand::thread_rng;

    fn shamir_add_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let x = ark_bn254::G1Projective::rand(&mut rng);
        let y = ark_bn254::G1Projective::rand(&mut rng);
        let x_shares = shamir::share_curve_point(x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_curve_point(y, threshold, num_parties, &mut rng);
        let should_result = x + y;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, x, y) in izip!(tx, x_shares, y_shares) {
            std::thread::spawn(move || tx.send(pointshare::add(&x, &y)));
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_curve_point(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_add() {
        shamir_add_inner(3, 1);
        shamir_add_inner(10, 4);
    }

    fn shamir_sub_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let x = ark_bn254::G1Projective::rand(&mut rng);
        let y = ark_bn254::G1Projective::rand(&mut rng);
        let x_shares = shamir::share_curve_point(x, threshold, num_parties, &mut rng);
        let y_shares = shamir::share_curve_point(y, threshold, num_parties, &mut rng);
        let should_result = x - y;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, x, y) in izip!(tx, x_shares, y_shares) {
            std::thread::spawn(move || tx.send(pointshare::sub(&x, &y)));
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_curve_point(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_sub() {
        shamir_sub_inner(3, 1);
        shamir_sub_inner(10, 4);
    }

    fn shamir_scalar_mul_public_point_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let public_point = ark_bn254::G1Projective::rand(&mut rng);
        let scalar = ark_bn254::Fr::rand(&mut rng);
        let scalar_shares = shamir::share_field_element(scalar, threshold, num_parties, &mut rng);
        let should_result = public_point * scalar;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, scalar) in izip!(tx, scalar_shares) {
            std::thread::spawn(move || {
                tx.send(pointshare::scalar_mul_public_point(scalar, &public_point))
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_curve_point(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_scalar_mul_public_point() {
        shamir_scalar_mul_public_point_inner(3, 1);
        shamir_scalar_mul_public_point_inner(10, 4);
    }

    fn shamir_scalar_mul_public_scalar_inner(num_parties: usize, threshold: usize) {
        let mut rng = thread_rng();
        let point = ark_bn254::G1Projective::rand(&mut rng);
        let public_scalar = ark_bn254::Fr::rand(&mut rng);
        let point_shares = shamir::share_curve_point(point, threshold, num_parties, &mut rng);
        let should_result = point * public_scalar;

        let mut tx = Vec::with_capacity(num_parties);
        let mut rx = Vec::with_capacity(num_parties);
        for _ in 0..num_parties {
            let (t, r) = mpsc::channel();
            tx.push(t);
            rx.push(r);
        }

        for (tx, point) in izip!(tx, point_shares) {
            std::thread::spawn(move || {
                tx.send(pointshare::scalar_mul_public_scalar(&point, &public_scalar))
            });
        }

        let mut results = Vec::with_capacity(num_parties);
        for r in rx {
            results.push(r.recv().unwrap());
        }

        let is_result =
            shamir::combine_curve_point(&results, &(1..=num_parties).collect_vec(), threshold)
                .unwrap();

        assert_eq!(is_result, should_result);
    }

    #[test]
    fn shamir_scalar_mul_public_scalar() {
        shamir_scalar_mul_public_scalar_inner(3, 1);
        shamir_scalar_mul_public_scalar_inner(10, 4);
    }

    // The single product goes through the dealing as well: no pairs, any threshold
    #[test]
    fn shamir_scalar_mul() {
        for (num_parties, threshold) in [(3, 1), (4, 1), (5, 2), (10, 4)] {
            let mut rng = thread_rng();
            let point = ark_bn254::G1Projective::rand(&mut rng);
            let scalar = ark_bn254::Fr::rand(&mut rng);
            let point_shares = shamir::share_curve_point(point, threshold, num_parties, &mut rng);
            let scalar_shares =
                shamir::share_field_element(scalar, threshold, num_parties, &mut rng);

            let nets = LocalNetwork::new(num_parties);
            let handles = izip!(nets, point_shares, scalar_shares)
                .map(|(net, point, scalar)| {
                    std::thread::spawn(move || {
                        let mut state: ShamirState<_> =
                            ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                                .unwrap()
                                .into();
                        let res = pointshare::scalar_mul(&point, scalar, &net, &mut state).unwrap();
                        assert_eq!(state.pairs_used(), 0);
                        res
                    })
                })
                .collect_vec();
            let results = handles.into_iter().map(|h| h.join().unwrap()).collect_vec();

            // The result must be a sharing of degree `threshold`
            for first in 0..num_parties - threshold {
                let parties = (first + 1..=first + threshold + 1).collect_vec();
                let shares = &results[first..=first + threshold];
                let is_result = shamir::combine_curve_point(shares, &parties, threshold).unwrap();
                assert_eq!(is_result, point * scalar);
            }
        }
    }

    #[test]
    fn shamir_scalar_mul_many() {
        const LEN: usize = 5;
        for (num_parties, threshold) in [(3, 1), (4, 1), (5, 2)] {
            let mut rng = thread_rng();
            let points = (0..LEN)
                .map(|_| ark_bn254::G1Projective::rand(&mut rng))
                .collect_vec();
            let scalars = (0..LEN)
                .map(|_| ark_bn254::Fr::rand(&mut rng))
                .collect_vec();
            let should_result = izip!(&points, &scalars).map(|(p, s)| *p * s).collect_vec();
            let mut point_shares = vec![vec![]; num_parties];
            for point in points {
                let shares = shamir::share_curve_point(point, threshold, num_parties, &mut rng);
                izip!(&mut point_shares, shares).for_each(|(p, s)| p.push(s));
            }
            let scalar_shares =
                shamir::share_field_elements(&scalars, threshold, num_parties, &mut rng);

            let nets = LocalNetwork::new(num_parties);
            let handles = izip!(nets, point_shares, scalar_shares)
                .map(|(net, points, scalars)| {
                    std::thread::spawn(move || {
                        let mut state: ShamirState<_> =
                            ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                                .unwrap()
                                .into();
                        let res = pointshare::scalar_mul_many(&points, &scalars, &net, &mut state)
                            .unwrap();
                        assert_eq!(state.pairs_used(), 0);
                        res
                    })
                })
                .collect_vec();
            let results = handles.into_iter().map(|h| h.join().unwrap()).collect_vec();

            // The result must be a sharing of degree `threshold`
            for first in 0..num_parties - threshold {
                let parties = (first + 1..=first + threshold + 1).collect_vec();
                for (i, expected) in should_result.iter().enumerate() {
                    let shares = results[first..=first + threshold]
                        .iter()
                        .map(|r| r[i])
                        .collect_vec();
                    let is_result =
                        shamir::combine_curve_point(&shares, &parties, threshold).unwrap();
                    assert_eq!(is_result, *expected);
                }
            }
        }
    }
}

mod binary_share {
    use itertools::{izip, Itertools};
    use mpc_core::protocols::shamir::{
        binary::{self, Gf256},
        ShamirPreprocessing, ShamirState,
    };
    use mpc_net::{local::LocalNetwork, Network};
    use rand::{thread_rng, Rng};

    const CONFIGS: [(usize, usize); 3] = [(3, 1), (4, 1), (5, 2)];

    /// Runs `f` for all parties, the first of which gets `inputs`, and returns their results.
    fn run_parties<I: Clone + Send + 'static, O: Send + 'static>(
        num_parties: usize,
        threshold: usize,
        inputs: I,
        f: impl Fn(Option<I>, &LocalNetwork, &mut ShamirState<ark_bn254::Fr>) -> O
            + Send
            + Sync
            + Copy
            + 'static,
    ) -> Vec<O> {
        let nets = LocalNetwork::new(num_parties);
        let handles = nets
            .into_iter()
            .map(|net| {
                let inputs = (net.id() == 0).then(|| inputs.clone());
                std::thread::spawn(move || {
                    let mut state = ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                        .unwrap()
                        .into();
                    f(inputs, &net, &mut state)
                })
            })
            .collect_vec();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    }

    fn random_bits(len: usize) -> Vec<Gf256> {
        let mut rng = thread_rng();
        (0..len).map(|_| Gf256::promote(rng.gen())).collect()
    }

    #[test]
    fn shamir_binary_and_xor() {
        const LEN: usize = 64;
        for (num_parties, threshold) in CONFIGS {
            let (a, b, c) = (random_bits(LEN), random_bits(LEN), random_bits(LEN));
            // (a & b) ^ c ^ 1, and a & b & c
            let should_result = izip!(&a, &b, &c)
                .map(|(a, b, c)| *a * *b + *c + Gf256(1))
                .chain(izip!(&a, &b, &c).map(|(a, b, c)| *a * *b * *c))
                .collect_vec();

            let inputs = [a, b, c].concat();
            let results = run_parties(num_parties, threshold, inputs, |inputs, net, state| {
                let state = state.dealing();
                let shares = state
                    .deal::<Gf256, _>(&[0], inputs.as_deref(), 3 * LEN, net)
                    .unwrap();
                let (a, rest) = shares[0].split_at(LEN);
                let (b, c) = rest.split_at(LEN);
                let ab = binary::and(a, b, net, state).unwrap();
                let abc = binary::and(&ab, c, net, state).unwrap();
                let mut res = izip!(ab, c)
                    .map(|(ab, c)| ab + *c + Gf256::promote(true))
                    .collect_vec();
                res.extend(abc);
                binary::open(&res, net, state).unwrap()
            });
            for is_result in results {
                assert_eq!(is_result, should_result);
            }
        }
    }

    #[test]
    fn shamir_binary_open_sums_of_products() {
        const LEN: usize = 64;
        const SLOTS: usize = 8;
        for (num_parties, threshold) in CONFIGS {
            let (a, b, plus) = (random_bits(LEN), random_bits(LEN), random_bits(SLOTS));
            let mut should_result = plus.clone();
            for (p, (a, b)) in izip!(&a, &b).enumerate() {
                should_result[p % SLOTS] += *a * *b;
            }

            let inputs = [a, b, plus].concat();
            let results = run_parties(num_parties, threshold, inputs, |inputs, net, state| {
                let state = state.dealing();
                let shares = state
                    .deal::<Gf256, _>(&[0], inputs.as_deref(), 2 * LEN + SLOTS, net)
                    .unwrap();
                let (a, rest) = shares[0].split_at(LEN);
                let (b, plus) = rest.split_at(LEN);
                // Twice, to also test that the streams of the zero sharings stay in step
                let first =
                    binary::open_sums_of_products(a, b, |p| p % SLOTS, plus, net, state).unwrap();
                let second =
                    binary::open_sums_of_products(a, b, |p| p % SLOTS, plus, net, state).unwrap();
                assert_eq!(first, second);
                first
            });
            for is_result in results {
                assert_eq!(is_result, should_result);
            }
        }
    }

    fn to_bits(value: u64, width: usize) -> Vec<Gf256> {
        (0..width)
            .map(|i| Gf256::promote(value >> i & 1 == 1))
            .collect()
    }

    fn from_bits(bits: &[Gf256]) -> u64 {
        assert!(bits.iter().all(|bit| bit.0 <= 1));
        bits.iter()
            .rev()
            .fold(0, |acc, bit| acc << 1 | bit.0 as u64)
    }

    fn random_numbers(len: usize, width: usize) -> Vec<u64> {
        let mut rng = thread_rng();
        (0..len)
            .map(|_| rng.gen::<u64>() & ((1 << width) - 1))
            .collect()
    }

    const WIDTHS: [usize; 5] = [1, 2, 5, 16, 29];

    #[test]
    fn shamir_binary_add() {
        const LEN: usize = 20;
        for ((num_parties, threshold), width) in CONFIGS.into_iter().cartesian_product(WIDTHS) {
            let (a, b) = (random_numbers(LEN, width), random_numbers(LEN, width));
            let should_result = izip!(&a, &b).map(|(a, b)| a + b).collect_vec();

            let inputs = a.iter().chain(&b).flat_map(|v| to_bits(*v, width));
            let inputs = inputs.collect_vec();
            let results = run_parties(num_parties, threshold, inputs, move |inputs, net, state| {
                let state = state.dealing();
                let shares = state
                    .deal::<Gf256, _>(&[0], inputs.as_deref(), 2 * LEN * width, net)
                    .unwrap();
                let numbers = shares[0].chunks(width).map(<[_]>::to_vec).collect_vec();
                let (a, b) = numbers.split_at(LEN);
                let sums = binary::add(a, b, net, state).unwrap();
                assert!(sums.iter().all(|sum| sum.len() == width + 1));
                binary::open(&sums.concat(), net, state).unwrap()
            });
            for is_result in results {
                let is_result = is_result.chunks(width + 1).map(from_bits).collect_vec();
                assert_eq!(is_result, should_result);
            }
        }
    }

    // Exact where the width has room for the sum, and modulo 2^width where it has not
    #[test]
    fn shamir_binary_sum() {
        const LEN: usize = 10;
        const WIDTH: usize = 16;
        for ((num_parties, threshold), summands, out) in
            itertools::iproduct!(CONFIGS, [1, 2, 3, 4, 5, 7], [WIDTH + 3, WIDTH, 5])
        {
            let numbers = random_numbers(summands * LEN, WIDTH);
            let should_result = (0..LEN)
                .map(|v| {
                    let sum: u64 = (0..summands).map(|s| numbers[s * LEN + v]).sum();
                    sum & ((1 << out) - 1)
                })
                .collect_vec();

            let inputs = numbers
                .iter()
                .flat_map(|v| to_bits(*v, WIDTH))
                .collect_vec();
            let results = run_parties(num_parties, threshold, inputs, move |inputs, net, state| {
                let state = state.dealing();
                let shares = state
                    .deal::<Gf256, _>(&[0], inputs.as_deref(), summands * LEN * WIDTH, net)
                    .unwrap();
                let numbers = shares[0].chunks(WIDTH).map(<[_]>::to_vec).collect_vec();
                let numbers = numbers.chunks(LEN).map(<[_]>::to_vec).collect_vec();
                let sums = binary::sum(numbers, out, net, state).unwrap();
                assert!(sums.len() == LEN && sums.iter().all(|sum| sum.len() == out));
                binary::open(&sums.concat(), net, state).unwrap()
            });
            for is_result in results {
                let is_result = is_result.chunks(out).map(from_bits).collect_vec();
                assert_eq!(is_result, should_result);
            }
        }
    }

    #[test]
    fn shamir_binary_subtract_from_public() {
        const LEN: usize = 20;
        for ((num_parties, threshold), width) in CONFIGS.into_iter().cartesian_product(WIDTHS) {
            let r = random_numbers(LEN, width);
            let public = move |chain: usize| (0x9e3779b97f4a7c15u64 >> chain) & ((1 << width) - 1);
            // The difference modulo 2^width with the borrow as the top bit
            let should_result = (0..LEN)
                .map(|i| public(i).wrapping_sub(r[i]) & ((1 << (width + 1)) - 1))
                .collect_vec();
            assert!((0..LEN).all(|i| (should_result[i] >> width == 1) == (public(i) < r[i])));

            let inputs = r.iter().flat_map(|v| to_bits(*v, width)).collect_vec();
            let results = run_parties(num_parties, threshold, inputs, move |inputs, net, state| {
                let state = state.dealing();
                let shares = state
                    .deal::<Gf256, _>(&[0], inputs.as_deref(), LEN * width, net)
                    .unwrap();
                let r = shares[0].chunks(width).map(<[_]>::to_vec).collect_vec();
                let operand = |chain: usize, i: usize| public(chain) >> i & 1 == 1;
                let (differences, borrows) =
                    binary::subtract_from_public(operand, &r, width, net, state).unwrap();
                let bits = izip!(differences, borrows)
                    .flat_map(|(mut difference, borrow)| {
                        difference.push(borrow);
                        difference
                    })
                    .collect_vec();
                binary::open(&bits, net, state).unwrap()
            });
            for is_result in results {
                let is_result = is_result.chunks(width + 1).map(from_bits).collect_vec();
                assert_eq!(is_result, should_result);
            }
        }
    }
}

mod bits {
    use ark_ff::{AdditiveGroup, BigInteger, Field, One, PrimeField, Zero};
    use itertools::Itertools;
    use mpc_core::protocols::shamir::{
        self, arithmetic, binary,
        bits::{self, DaBits},
        ShamirPreprocessing, ShamirState,
    };
    use mpc_net::local::LocalNetwork;

    const CONFIGS: [(usize, usize); 3] = [(3, 1), (4, 1), (5, 2)];
    const LEN: usize = 64;

    /// Runs `f` for all parties and returns the result, which must be the same for all.
    fn run_parties<O: Send + PartialEq + std::fmt::Debug + 'static>(
        num_parties: usize,
        f: impl Fn(&LocalNetwork) -> O + Send + Sync + Copy + 'static,
    ) -> O {
        let handles = LocalNetwork::new(num_parties)
            .into_iter()
            .map(|net| std::thread::spawn(move || f(&net)))
            .collect_vec();
        let mut results = handles.into_iter().map(|h| h.join().unwrap());
        let result = results.next().unwrap();
        assert!(results.all(|r| r == result));
        result
    }

    fn state<F: PrimeField>(
        num_parties: usize,
        threshold: usize,
        net: &LocalNetwork,
    ) -> ShamirState<F> {
        ShamirPreprocessing::new(num_parties, threshold, 0, net)
            .unwrap()
            .into()
    }

    /// Asserts that the values are bits and not all the same, and returns them.
    fn assert_bits<F: PrimeField>(values: &[F]) -> Vec<bool> {
        assert!(values.iter().all(|v| v.is_zero() || v.is_one()));
        assert!(values.iter().any(|v| v.is_zero()) && values.iter().any(|v| v.is_one()));
        values.iter().map(|v| v.is_one()).collect()
    }

    #[test]
    fn shamir_random_bits() {
        for (num_parties, threshold) in CONFIGS {
            let bits = run_parties(num_parties, move |net| {
                let mut state = state::<ark_bn254::Fr>(num_parties, threshold, net);
                let bits = bits::random_bits(LEN, net, &mut state).unwrap();
                assert_eq!(state.pairs_used(), LEN * threshold);
                arithmetic::open_vec(&bits, net, &mut state).unwrap()
            });
            assert_bits(&bits);
        }
    }

    #[test]
    fn shamir_random_bits_both() {
        for (num_parties, threshold) in CONFIGS {
            let (a, b) = run_parties(num_parties, move |net| {
                let mut state_a = state::<ark_bn254::Fr>(num_parties, threshold, net);
                let mut state_b = state::<ark_bls12_381::Fr>(num_parties, threshold, net);
                let (a, b) = bits::random_bits_both(LEN, net, &mut state_a, &mut state_b).unwrap();
                (
                    arithmetic::open_vec(&a, net, &mut state_a).unwrap(),
                    arithmetic::open_vec(&b, net, &mut state_b).unwrap(),
                )
            });
            assert_eq!(assert_bits(&a), assert_bits(&b));
        }
    }

    // The halves of daBits share the same bits, and bits over GF(2^8) keep their value
    // when they move to the field, with prepared daBits and with fresh ones
    #[test]
    fn shamir_dabits_to_field() {
        const PREPARED: usize = 40;
        for (num_parties, threshold) in CONFIGS {
            let (binary, field, converted) = run_parties(num_parties, move |net| {
                let mut state = state::<ark_bn254::Fr>(num_parties, threshold, net);
                let (binary, field) = DaBits::generate(LEN, net, &mut state).unwrap();
                let mut dabits = DaBits::default();
                dabits.prepare(PREPARED, net, &mut state).unwrap();
                assert_eq!(dabits.len(), PREPARED);
                let converted = bits::to_field(&binary, &mut dabits, net, &mut state).unwrap();
                assert!(dabits.is_empty());
                assert_eq!(dabits.shortfall(), LEN - PREPARED);
                (
                    binary::open(&binary, net, state.dealing()).unwrap(),
                    arithmetic::open_vec(&field, net, &mut state).unwrap(),
                    arithmetic::open_vec(&converted, net, &mut state).unwrap(),
                )
            });
            let bits = assert_bits(&field);
            assert_eq!(bits, assert_bits(&converted));
            assert_eq!(bits, binary.iter().map(|b| b.0 == 1).collect_vec());
            assert!(binary.iter().all(|b| b.0 <= 1));
        }
    }

    /// Shares `values` among the parties and runs `f` for all of them with their shares.
    fn run_with_shares<O: Send + PartialEq + std::fmt::Debug + 'static>(
        num_parties: usize,
        threshold: usize,
        values: &[ark_bn254::Fr],
        f: impl Fn(Vec<shamir::ShamirPrimeFieldShare<ark_bn254::Fr>>, &LocalNetwork) -> O
            + Send
            + Sync
            + Copy
            + 'static,
    ) -> O {
        let shares =
            shamir::share_field_elements(values, threshold, num_parties, &mut rand::thread_rng());
        let handles = LocalNetwork::new(num_parties)
            .into_iter()
            .zip(shares)
            .map(|(net, shares)| std::thread::spawn(move || f(shares, &net)))
            .collect_vec();
        let mut results = handles.into_iter().map(|h| h.join().unwrap());
        let result = results.next().unwrap();
        assert!(results.all(|r| r == result));
        result
    }

    #[test]
    fn shamir_decompose_bounded() {
        const COUNT: usize = 10;
        for ((num_parties, threshold), num_bits) in
            CONFIGS.into_iter().cartesian_product([0, 1, 13, 64, 140])
        {
            assert!(bits::bounded_fits::<ark_bn254::Fr>(num_bits, threshold));
            // Uniform below 2^num_bits, and the largest such value
            let mut values = (0..COUNT)
                .map(|_| {
                    let bits = (0..num_bits).map(|_| rand::random::<bool>());
                    bits.fold(ark_bn254::Fr::from(0), |acc, bit| {
                        acc.double() + ark_bn254::Fr::from(bit)
                    })
                })
                .collect_vec();
            values.push(ark_bn254::Fr::from(2).pow([num_bits as u64]) - ark_bn254::Fr::from(1));

            let opened = run_with_shares(num_parties, threshold, &values, move |values, net| {
                let mut state = state::<ark_bn254::Fr>(num_parties, threshold, net);
                let mut dabits = DaBits::default();
                let bits = bits::decompose_bounded(&values, num_bits, &mut dabits, net, &mut state)
                    .unwrap();
                assert!(bits.iter().all(|bits| bits.len() == num_bits));
                arithmetic::open_vec(&bits.concat(), net, &mut state).unwrap()
            });
            let should_result = values
                .iter()
                .flat_map(|v| (0..num_bits).map(|i| v.into_bigint().get_bit(i)))
                .collect_vec();
            let is_result = opened
                .iter()
                .map(|bit| {
                    assert!(bit.is_zero() || bit.is_one());
                    bit.is_one()
                })
                .collect_vec();
            assert_eq!(is_result, should_result);
        }
    }

    #[test]
    fn shamir_decompose_bounded_too_wide() {
        assert!(!bits::bounded_fits::<ark_bn254::Fr>(152, 1));
        let nets = LocalNetwork::new(3);
        let handles = nets.into_iter().map(|net| {
            std::thread::spawn(move || {
                let mut state = state::<ark_bn254::Fr>(3, 1, &net);
                bits::decompose_bounded_binary(&[Default::default()], 152, &net, &mut state)
                    .is_err()
            })
        });
        assert!(handles.collect_vec().into_iter().all(|h| h.join().unwrap()));
    }

    #[test]
    fn shamir_lt_and_eq_bounded() {
        const NUM_BITS: usize = 32;
        for (num_parties, threshold) in CONFIGS {
            let pairs: Vec<(u64, u64)> = vec![
                (0, 0),
                (0, 1),
                (1, 0),
                (u32::MAX as u64, u32::MAX as u64),
                (0, u32::MAX as u64),
                (u32::MAX as u64, 0),
                (rand::random::<u32>() as u64, rand::random::<u32>() as u64),
                (12345, 12346),
            ];
            let values = pairs
                .iter()
                .flat_map(|(a, b)| [*a, *b])
                .map(ark_bn254::Fr::from)
                .collect_vec();
            let (less, equal) = run_with_shares(num_parties, threshold, &values, move |v, net| {
                let mut state = state::<ark_bn254::Fr>(num_parties, threshold, net);
                let mut dabits = DaBits::default();
                let (a, b): (Vec<_>, Vec<_>) = v.iter().copied().tuples().unzip();
                let (less, equal) =
                    bits::lt_and_eq_bounded(&a, &b, NUM_BITS, &mut dabits, net, &mut state)
                        .unwrap();
                // Two bits per pair reach the field, and nothing is multiplied there.
                assert_eq!(dabits.shortfall(), 2 * a.len());
                assert_eq!(state.pairs_used(), 2 * a.len() * threshold);
                (
                    arithmetic::open_vec(&less, net, &mut state).unwrap(),
                    arithmetic::open_vec(&equal, net, &mut state).unwrap(),
                )
            });
            let as_field =
                |bits: Vec<bool>| bits.into_iter().map(ark_bn254::Fr::from).collect_vec();
            assert_eq!(less, as_field(pairs.iter().map(|(a, b)| a < b).collect()));
            assert_eq!(equal, as_field(pairs.iter().map(|(a, b)| a == b).collect()));
        }
    }
}

// The full decomposition works for every prime field: the mask is uniform in the field.
mod decompose {
    use ark_ff::{BigInteger, PrimeField};
    use itertools::{izip, Itertools};
    use mpc_core::protocols::shamir::{
        self, arithmetic,
        bits::{self, DaBits, EdaBits},
        ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState,
    };
    use mpc_net::local::LocalNetwork;

    type Fq = ark_pallas::Fq;
    const COUNT: usize = 6;

    /// Shares `values` among the parties and runs `f` for all of them with their shares.
    /// Returns the opened bits, which must be the same for all.
    fn run_with_shares<F: PrimeField>(
        num_parties: usize,
        threshold: usize,
        values: &[F],
        f: impl Fn(
                Vec<ShamirPrimeFieldShare<F>>,
                &LocalNetwork,
                &mut ShamirState<F>,
            ) -> Vec<Vec<ShamirPrimeFieldShare<F>>>
            + Send
            + Sync
            + Copy
            + 'static,
    ) -> Vec<bool> {
        let shares =
            shamir::share_field_elements(values, threshold, num_parties, &mut rand::thread_rng());
        let handles = LocalNetwork::new(num_parties)
            .into_iter()
            .zip(shares)
            .map(|(net, shares)| {
                std::thread::spawn(move || {
                    let mut state = ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                        .unwrap()
                        .into();
                    let bits = f(shares, &net, &mut state).concat();
                    arithmetic::open_vec(&bits, &net, &mut state).unwrap()
                })
            })
            .collect_vec();
        let mut results = handles.into_iter().map(|h| h.join().unwrap());
        let result = results.next().unwrap();
        assert!(results.all(|r| r == result));
        assert!(result.iter().all(|bit| bit.is_zero() || bit.is_one()));
        result.iter().map(|bit| bit.is_one()).collect()
    }

    fn bits_of<F: PrimeField>(values: &[F], num_bits: usize) -> Vec<bool> {
        let bits = |v: &F| {
            (0..num_bits)
                .map(|i| v.into_bigint().get_bit(i))
                .collect_vec()
        };
        values.iter().flat_map(bits).collect()
    }

    /// Random values, and those at the ends of the range.
    fn values<F: PrimeField>() -> Vec<F> {
        let mut rng = rand::thread_rng();
        let mut values = (0..COUNT - 3).map(|_| F::rand(&mut rng)).collect_vec();
        values.extend([F::zero(), F::one(), -F::one()]);
        values
    }

    /// Pools refuse a state with another threshold than the one they were filled with.
    #[test]
    fn shamir_pools_are_bound_to_the_sharing() {
        let handles = LocalNetwork::new(5).into_iter().map(|net| {
            std::thread::spawn(move || {
                let mut low: ShamirState<Fq> =
                    ShamirPreprocessing::new(5, 1, 0, &net).unwrap().into();
                let mut high: ShamirState<Fq> =
                    ShamirPreprocessing::new(5, 2, 0, &net).unwrap().into();
                let mut dabits = DaBits::default();
                dabits.prepare(1, &net, &mut low).unwrap();
                assert!(dabits.take(1, &net, &mut high).is_err());
                assert_eq!(dabits.take(1, &net, &mut low).unwrap().1.len(), 1);
                let mut edabits = EdaBits::generate(1, &net, &mut low).unwrap();
                assert!(edabits.take(1, &net, &mut high).is_err());
                assert!(edabits.prepare(1, &net, &mut high).is_err());
                assert_eq!(edabits.take(1, &net, &mut low).unwrap().len(), 1);
            })
        });
        handles
            .collect_vec()
            .into_iter()
            .for_each(|h| h.join().unwrap());
    }

    // With prepared edaBits and daBits for a part of the values, and fresh ones for the rest
    fn decompose<F: PrimeField>() {
        for ((num_parties, threshold), num_bits) in [(3, 1), (4, 1), (5, 2), (7, 3)]
            .into_iter()
            .cartesian_product([F::MODULUS_BIT_SIZE as usize, 10])
        {
            let values = values::<F>();
            let is_result = run_with_shares(
                num_parties,
                threshold,
                &values,
                move |values, net, state| {
                    let (mut edabits, mut dabits) = (EdaBits::default(), DaBits::default());
                    edabits.prepare(COUNT - 2, net, state).unwrap();
                    dabits.prepare(num_bits, net, state).unwrap();
                    let bits =
                        bits::decompose(&values, num_bits, &mut edabits, &mut dabits, net, state)
                            .unwrap();
                    assert_eq!((edabits.len(), edabits.shortfall()), (0, 2));
                    assert_eq!(dabits.shortfall(), (COUNT - 1) * num_bits);
                    bits
                },
            );
            assert_eq!(is_result, bits_of(&values, num_bits));
        }
    }

    #[test]
    fn shamir_decompose_pallas() {
        decompose::<Fq>();
    }

    // Moduli far from a power of two: about 0.76 * 2^254 and 0.91 * 2^255
    #[test]
    fn shamir_decompose_bn254() {
        decompose::<ark_bn254::Fr>();
    }

    #[test]
    fn shamir_decompose_bls12_381() {
        decompose::<ark_bls12_381::Fr>();
    }

    #[test]
    fn shamir_decompose_more_bits_than_the_field() {
        let handles = LocalNetwork::new(3).into_iter().map(|net| {
            std::thread::spawn(move || {
                let mut state: ShamirState<ark_bn254::Fr> =
                    ShamirPreprocessing::new(3, 1, 0, &net).unwrap().into();
                let mut edabits = EdaBits::default();
                bits::decompose_binary(&[Default::default()], 255, &mut edabits, &net, &mut state)
                    .is_err()
            })
        });
        assert!(handles.collect_vec().into_iter().all(|h| h.join().unwrap()));
    }

    fn decompose_products<F: PrimeField>() {
        let num_bits = F::MODULUS_BIT_SIZE as usize;
        for (num_parties, threshold) in [(3, 1), (5, 2)] {
            let (a, b, c) = (values::<F>(), values::<F>(), values::<F>());
            let should_result = izip!(&a, &b, &c).map(|(a, b, c)| *a * b + c).collect_vec();
            let inputs = [a, b, c].concat();
            let is_result = run_with_shares(
                num_parties,
                threshold,
                &inputs,
                move |inputs, net, state| {
                    let (a, rest) = inputs.split_at(COUNT);
                    let (b, c) = rest.split_at(COUNT);
                    let (mut edabits, mut dabits) = (EdaBits::default(), DaBits::default());
                    bits::decompose_products(
                        a,
                        b,
                        c,
                        num_bits,
                        &mut edabits,
                        &mut dabits,
                        net,
                        state,
                    )
                    .unwrap()
                },
            );
            assert_eq!(is_result, bits_of(&should_result, num_bits));
        }
    }

    #[test]
    fn shamir_decompose_products_pallas() {
        decompose_products::<Fq>();
    }

    #[test]
    fn shamir_decompose_products_bn254() {
        decompose_products::<ark_bn254::Fr>();
    }
}

mod shuffle {
    use itertools::Itertools;
    use mpc_core::protocols::shamir::{
        self, arithmetic,
        binary::{self, Gf256},
        shuffle::{self, Rows, ShuffleState},
        ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState,
    };
    use mpc_net::{local::LocalNetwork, Network};

    const CONFIGS: [(usize, usize); 4] = [(3, 1), (4, 1), (5, 2), (7, 3)];
    const LEN: usize = 100;
    const WIDTH: usize = 2;

    type Fr = ark_bn254::Fr;

    /// Shares `values` among the parties and runs `f` for all of them with their shares.
    /// Returns the result, which must be the same for all.
    fn run_with_shares<O: Send + PartialEq + std::fmt::Debug + 'static>(
        num_parties: usize,
        threshold: usize,
        values: &[Fr],
        f: impl Fn(Vec<ShamirPrimeFieldShare<Fr>>, &LocalNetwork, &mut ShamirState<Fr>) -> O
            + Send
            + Sync
            + Copy
            + 'static,
    ) -> O {
        let shares =
            shamir::share_field_elements(values, threshold, num_parties, &mut rand::thread_rng());
        let handles = LocalNetwork::new(num_parties)
            .into_iter()
            .zip(shares)
            .map(|(net, shares)| {
                std::thread::spawn(move || {
                    let mut state = ShamirPreprocessing::new(num_parties, threshold, 0, &net)
                        .unwrap()
                        .into();
                    f(shares, &net, &mut state)
                })
            })
            .collect_vec();
        let mut results = handles.into_iter().map(|h| h.join().unwrap());
        let result = results.next().unwrap();
        assert!(results.all(|r| r == result));
        result
    }

    /// Row `i` is `(i, i + LEN)`.
    fn rows() -> Vec<Fr> {
        (0..LEN)
            .flat_map(|i| [i, i + LEN])
            .map(|v| Fr::from(v as u64))
            .collect()
    }

    /// Asserts that `shuffled` has the rows of [`rows`] in another order.
    fn assert_shuffled(shuffled: &[Fr]) {
        let rows = rows();
        assert_ne!(shuffled, rows);
        let sorted = shuffled.chunks(WIDTH).sorted().collect_vec().concat();
        assert_eq!(sorted, rows);
    }

    #[test]
    fn shamir_shuffle_and_undo() {
        for (num_parties, threshold) in CONFIGS {
            let (shuffled, again, restored) =
                run_with_shares(num_parties, threshold, &rows(), move |rows, net, state| {
                    let mut shuffles = ShuffleState::new(num_parties, threshold, net).unwrap();
                    let pi = shuffles.random_permutation(LEN);
                    let mut run = |rows: &[_], undo| {
                        shuffle::shuffle(&shuffles, &pi, rows, WIDTH, undo, net, state).unwrap()
                    };
                    let shuffled = run(&rows, false);
                    // The same shuffle moves other rows in the same way
                    let again = run(&rows, false);
                    assert_ne!(shuffled, again);
                    let restored = run(&shuffled, true);
                    assert_eq!(state.pairs_used(), 0);
                    (
                        arithmetic::open_vec(&shuffled, net, state).unwrap(),
                        arithmetic::open_vec(&again, net, state).unwrap(),
                        arithmetic::open_vec(&restored, net, state).unwrap(),
                    )
                });
            assert_shuffled(&shuffled);
            assert_eq!(shuffled, again);
            assert_eq!(restored, rows());
        }
    }

    // Fresh permutations differ, and rows over GF(2^8) travel with those of a prime field
    #[test]
    fn shamir_shuffle_many() {
        for (num_parties, threshold) in CONFIGS {
            let (first, second, bytes) =
                run_with_shares(num_parties, threshold, &rows(), move |rows, net, state| {
                    let mut shuffles = ShuffleState::new(num_parties, threshold, net).unwrap();
                    // Row `i` over GF(2^8) is the byte `i`, dealt by party 0
                    let bytes = (net.id() == 0).then(|| (0..LEN as u8).map(Gf256).collect_vec());
                    let bytes = state
                        .dealing()
                        .deal(&[0], bytes.as_deref(), LEN, net)
                        .unwrap()
                        .remove(0);

                    let pi = shuffles.random_permutation(LEN);
                    let mut field = Rows::new(ShamirPrimeFieldShare::convert_vec(rows.clone()), 2);
                    let mut bytes = Rows::new(bytes, 1);
                    shuffles
                        .shuffle_many(
                            &pi,
                            &mut [&mut field, &mut bytes],
                            false,
                            net,
                            state.dealing(),
                        )
                        .unwrap();
                    let first = ShamirPrimeFieldShare::convert_vec_rev(field.into_cells());

                    let pi = shuffles.random_permutation(LEN);
                    let second =
                        shuffle::shuffle(&shuffles, &pi, &rows, WIDTH, false, net, state).unwrap();
                    (
                        arithmetic::open_vec(&first, net, state).unwrap(),
                        arithmetic::open_vec(&second, net, state).unwrap(),
                        binary::open(&bytes.into_cells(), net, state.dealing()).unwrap(),
                    )
                });
            assert_shuffled(&first);
            assert_shuffled(&second);
            assert_ne!(first, second);
            let moved = first.iter().step_by(WIDTH).copied().collect_vec();
            let bytes = bytes.iter().map(|b| Fr::from(b.0)).collect_vec();
            assert_eq!(moved, bytes);
        }
    }
}

mod sort {
    use ark_ff::PrimeField;
    use itertools::Itertools;
    use mpc_core::protocols::shamir::{
        self, arithmetic,
        shuffle::{Rows, ShuffleState},
        sort::{self, Position},
        ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState,
    };
    use mpc_net::local::LocalNetwork;
    use rand::Rng;

    type Fr = ark_bn254::Fr;

    /// Sorts two segments by keys of `key_bits` bits, with the bits and positions shared
    /// over `P`, moves a column over another field into the sorted order and back.
    fn sort_inner<P: PrimeField>(num_parties: usize, threshold: usize, key_bits: usize) {
        const LEN: usize = 60;
        const SPLIT: usize = 25;
        let mut rng = rand::thread_rng();
        let keys = (0..LEN)
            .map(|_| rng.gen_range(0..1u64 << key_bits))
            .collect_vec();
        // Key and index, to see that the sort is stable
        let payload = (0..LEN)
            .map(|i| Fr::from(keys[i] * 1000 + i as u64))
            .collect_vec();
        let mut should_result = payload[..SPLIT].iter().copied().sorted().collect_vec();
        should_result.extend(payload[SPLIT..].iter().copied().sorted());

        let bits = (0..key_bits)
            .flat_map(|bit| keys.iter().map(move |key| P::from(key >> bit & 1)))
            .collect_vec();
        let bits = shamir::share_field_elements(&bits, threshold, num_parties, &mut rng);
        let rows = shamir::share_field_elements(&payload, threshold, num_parties, &mut rng);

        let handles = LocalNetwork::new(num_parties)
            .into_iter()
            .zip(bits.into_iter().zip(rows))
            .map(|(net, (bits, rows))| {
                std::thread::spawn(move || {
                    let net = &net;
                    let mut positions: ShamirState<P> =
                        ShamirPreprocessing::new(num_parties, threshold, 0, net)
                            .unwrap()
                            .into();
                    let mut field: ShamirState<Fr> =
                        ShamirPreprocessing::new(num_parties, threshold, 0, net)
                            .unwrap()
                            .into();
                    let mut shuffles = ShuffleState::new(num_parties, threshold, net).unwrap();
                    let bits = bits.chunks(LEN).map(<[_]>::to_vec).collect_vec();
                    let segments = [0..SPLIT, SPLIT..LEN];

                    let rho = sort::sort_permutation(
                        &bits,
                        &segments,
                        &mut shuffles,
                        net,
                        &mut positions,
                    )
                    .unwrap();
                    let opened =
                        sort::open_permutation(&rho, &mut [], &mut shuffles, net, &mut positions)
                            .unwrap();
                    let mut rows = Rows::new(ShamirPrimeFieldShare::convert_vec(rows), 1);
                    opened
                        .apply_inverse(&mut [&mut rows], &shuffles, net, field.dealing())
                        .unwrap();
                    let sorted = ShamirPrimeFieldShare::convert_vec_rev(rows.into_cells());
                    let mut rows = Rows::new(ShamirPrimeFieldShare::convert_vec(sorted.clone()), 1);
                    opened
                        .apply(&mut [&mut rows], &shuffles, net, field.dealing())
                        .unwrap();
                    let restored = ShamirPrimeFieldShare::convert_vec_rev(rows.into_cells());
                    (
                        arithmetic::open_vec(&sorted, net, &mut field).unwrap(),
                        arithmetic::open_vec(&restored, net, &mut field).unwrap(),
                    )
                })
            })
            .collect_vec();
        for handle in handles {
            let (sorted, restored) = handle.join().unwrap();
            assert_eq!(sorted, should_result);
            assert_eq!(restored, payload);
        }
    }

    // One digit, and three digits of 4, 3 and 3 bits
    #[test]
    fn shamir_sort() {
        for (num_parties, threshold) in [(3, 1), (4, 1), (5, 2)] {
            for key_bits in [1, 3, 10] {
                sort_inner::<Fr>(num_parties, threshold, key_bits);
            }
        }
    }

    #[test]
    fn shamir_sort_small_position_field() {
        sort_inner::<Position>(3, 1, 10);
        sort_inner::<Position>(5, 2, 6);
    }
}
