import unittest

from replay import ReplayWindow


class ReplayWindowTests(unittest.TestCase):
    def test_accepts_first_counter_and_rejects_duplicate(self):
        window = ReplayWindow()

        self.assertTrue(window.check(0))
        window.update(0)
        self.assertFalse(window.check(0))

    def test_accepts_unseen_out_of_order_counter_only_once(self):
        window = ReplayWindow()

        self.assertTrue(window.check(5))
        window.update(5)
        self.assertTrue(window.check(3))
        window.update(3)
        self.assertFalse(window.check(3))

    def test_rejects_too_old_counter_but_accepts_boundary_counter(self):
        window = ReplayWindow()
        window.update(100)

        self.assertFalse(window.check(36))
        self.assertTrue(window.check(37))
        window.update(37)
        self.assertFalse(window.check(37))

    def test_large_jump_makes_previous_counter_too_old(self):
        window = ReplayWindow()
        window.update(0)
        self.assertTrue(window.check(1000))
        window.update(1000)

        self.assertFalse(window.check(0))

    def test_check_does_not_change_window_state(self):
        window = ReplayWindow()

        results = [window.check(0) for _ in range(5)]
        self.assertEqual(results, [True] * 5)

        window.update(0)
        self.assertFalse(window.check(0))


if __name__ == "__main__":
    unittest.main()
