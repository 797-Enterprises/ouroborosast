const db = require('./db')

function vulnerableIncludes (req, res) {
  const id = req.body.id
  db.reviews.findOne({ _id: id }).then(review => {
    var likedBy = review.likedBy
    if (!likedBy.includes(req.user.email)) {
      // ruleid: ouroborosast.toctou-check-then-update-race-condition
      db.reviews.update(
        { _id: id },
        { $inc: { likesCount: 1 } }
      ).then(r => res.json(r))
    } else {
      res.status(403).json({ error: 'Not allowed' })
    }
  })
}

function vulnerableIndexOf (req, res) {
  db.coupons.findOne({ _id: req.body.id }).then(coupon => {
    if (coupon.usedBy.indexOf(req.user.id) === -1) {
      // ruleid: ouroborosast.toctou-check-then-update-race-condition
      db.coupons.updateOne({ _id: coupon._id }, { $push: { usedBy: req.user.id } })
    }
  })
}

function safeAtomic (req, res) {
  // ok: ouroborosast.toctou-check-then-update-race-condition
  db.reviews.update(
    { _id: req.body.id, likedBy: { $ne: req.user.email } },
    { $addToSet: { likedBy: req.user.email }, $inc: { likesCount: 1 } }
  ).then(r => res.json(r))
}

function safeNoUpdate (req, res) {
  db.reviews.findOne({ _id: req.body.id }).then(review => {
    if (!review.likedBy.includes(req.user.email)) {
      res.json({ canLike: true })
    } else {
      res.status(403).json({ error: 'Not allowed' })
    }
  })
}

function safeNoGuard (req, res) {
  db.reviews.findOne({ _id: req.body.id }).then(review => {
    // ok: ouroborosast.toctou-check-then-update-race-condition
    db.audit.update({ _id: review._id }, { $set: { seen: true } })
  })
}
