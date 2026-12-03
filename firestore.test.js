const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ADMIN_UID = "admin_teacher_1";
const ADMIN_EMAIL = "studentmanagementsoftware@gmail.com";
const ALICE_UID = "student_alice_uid";
const ALICE_EMAIL = "alice.roy@gmail.com";
const BOB_UID = "student_bob_uid";
const BOB_EMAIL = "bob.sen@gmail.com";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function adminContext() {
  return testEnv.authenticatedContext(ADMIN_UID, {
    email: ADMIN_EMAIL,
    email_verified: true,
  });
}

function studentContext(uid, email, emailVerified = true) {
  return testEnv.authenticatedContext(uid, {
    email,
    email_verified: emailVerified,
  });
}

function pastDate(msOffset = 5000) {
  return new Date(Date.now() - msOffset);
}

async function seedApprovedStudent(uid, email, studentDocId, studentId, batch = "Morning A") {
  const ts = pastDate(10000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection("students").doc(studentDocId).set({
      studentId,
      fullName: studentId === "OV2026001" ? "Alice Roy" : "Bob Sen",
      email,
      className: "Class 10",
      batch,
      currentStatus: "Active",
      accountStatus: "ACTIVE",
      authUid: uid,
      createdAt: ts,
      updatedAt: ts,
    });
    await db.collection("invitations").doc(`inv_${studentId}`).set({
      studentDocId,
      studentId,
      email,
      fullName: studentId === "OV2026001" ? "Alice Roy" : "Bob Sen",
      className: "Class 10",
      batch,
      status: "APPROVED",
      claimedUid: uid,
      emailVerified: true,
      createdAt: ts,
      updatedAt: ts,
    });
    await db.collection("users").doc(uid).set({
      uid,
      email,
      displayName: studentId === "OV2026001" ? "Alice Roy" : "Bob Sen",
      role: "STUDENT",
      status: "APPROVED",
      invitationId: `inv_${studentId}`,
      studentDocId,
      studentId,
      className: "Class 10",
      batch,
      createdAt: ts,
      updatedAt: ts,
    });
  });
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user cannot read or write any collection", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("students").get());
  await assertFails(unauthDb.collection("notices").get());
  await assertFails(unauthDb.collection("attendance").get());
  await assertFails(
    unauthDb.collection("students").doc("stu_1").set({
      studentId: "OV2026001",
      fullName: "Hacker",
      email: "hacker@gmail.com",
      className: "10",
      batch: "A",
      currentStatus: "Active",
      accountStatus: "ACTIVE",
      createdAt: pastDate(),
      updatedAt: pastDate(),
    })
  );
});

test("Email spoofing with email_verified=false is rejected even with admin email", async () => {
  const spoofDb = testEnv.authenticatedContext("spoof_uid", {
    email: ADMIN_EMAIL,
    email_verified: false,
  }).firestore();
  await assertFails(spoofDb.collection("students").get());
  await assertFails(spoofDb.collection("activity_logs").get());
});

test("Admin can create, update, and list students, invitations, and activity logs", async () => {
  const db = adminContext().firestore();
  const ts = pastDate();

  await assertSucceeds(
    db.collection("admins").doc(ADMIN_UID).set({
      uid: ADMIN_UID,
      email: ADMIN_EMAIL,
      displayName: "Principal Admin",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    db.collection("students").doc("OV2026001").set({
      studentId: "OV2026001",
      fullName: "Alice Roy",
      fatherName: "Subhash Roy",
      motherName: "Mina Roy",
      dateOfBirth: "15/08/2008",
      gender: "Female",
      phoneNumber: "9876543210",
      email: ALICE_EMAIL,
      address: "Kolkata, WB",
      emergencyContact: "9876543211",
      admissionDate: "01/04/2026",
      joiningDate: "05/04/2026",
      className: "Class 10",
      batch: "Morning A",
      rollNumber: "01",
      currentStatus: "Active",
      accountStatus: "INVITED",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    db.collection("invitations").doc("inv_OV2026001").set({
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      email: ALICE_EMAIL,
      fullName: "Alice Roy",
      className: "Class 10",
      batch: "Morning A",
      status: "INVITED",
      emailVerified: false,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Reject ghost field ("id") in students
  await assertFails(
    db.collection("students").doc("OV2026002").set({
      id: "OV2026002",
      studentId: "OV2026002",
      fullName: "Bob Sen",
      email: BOB_EMAIL,
      className: "Class 10",
      batch: "Morning A",
      currentStatus: "Active",
      accountStatus: "INVITED",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    db.collection("activity_logs").doc("log_1").set({
      actionType: "STUDENT_ADD",
      title: "Student Added",
      description: "Added Alice Roy (OV2026001)",
      actorUid: ADMIN_UID,
      actorEmail: ADMIN_EMAIL,
      displayDate: "03/12/2026 10:00",
      createdAt: ts,
    })
  );

  await assertSucceeds(db.collection("students").get());
  await assertSucceeds(db.collection("activity_logs").get());
});

test("Student invitation claim & privilege escalation protection", async () => {
  const admDb = adminContext().firestore();
  const ts = pastDate(10000);
  await admDb.collection("students").doc("OV2026001").set({
    studentId: "OV2026001",
    fullName: "Alice Roy",
    email: ALICE_EMAIL,
    className: "Class 10",
    batch: "Morning A",
    currentStatus: "Active",
    accountStatus: "INVITED",
    createdAt: ts,
    updatedAt: ts,
  });
  await admDb.collection("invitations").doc("inv_OV2026001").set({
    studentDocId: "OV2026001",
    studentId: "OV2026001",
    email: ALICE_EMAIL,
    fullName: "Alice Roy",
    className: "Class 10",
    batch: "Morning A",
    status: "INVITED",
    emailVerified: false,
    createdAt: ts,
    updatedAt: ts,
  });

  // Unregistered student cannot read Alice's invitation, run unfiltered queries, or create /users profile
  const bobDb = studentContext(BOB_UID, BOB_EMAIL).firestore();
  await assertFails(bobDb.collection("invitations").get());
  await assertFails(bobDb.collection("invitations").doc("inv_OV2026001").get());
  await assertFails(bobDb.collection("invitations").where("email", "==", ALICE_EMAIL).get());
  const bobInvSnap = await assertSucceeds(bobDb.collection("invitations").where("email", "==", BOB_EMAIL).get());
  if (!bobInvSnap.empty) throw new Error("Expected empty invitation result for Bob");
  await assertFails(
    bobDb.collection("users").doc(BOB_UID).set({
      uid: BOB_UID,
      email: BOB_EMAIL,
      displayName: "Bob",
      role: "STUDENT",
      status: "PENDING_APPROVAL",
      invitationId: "inv_OV2026001",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Alice can query her own invitation and claim it
  const aliceDb = studentContext(ALICE_UID, ALICE_EMAIL).firestore();
  await assertSucceeds(aliceDb.collection("invitations").where("email", "==", ALICE_EMAIL).get());

  // Alice CANNOT self-assign ADMIN or APPROVED status
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).set({
      uid: ALICE_UID,
      email: ALICE_EMAIL,
      displayName: "Alice Roy",
      role: "ADMIN",
      status: "APPROVED",
      invitationId: "inv_OV2026001",
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).set({
      uid: ALICE_UID,
      email: ALICE_EMAIL,
      displayName: "Alice Roy",
      role: "STUDENT",
      status: "APPROVED",
      invitationId: "inv_OV2026001",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Valid claim: REGISTERED + PENDING_APPROVAL
  await assertSucceeds(
    aliceDb.collection("invitations").doc("inv_OV2026001").update({
      status: "REGISTERED",
      claimedUid: ALICE_UID,
      emailVerified: true,
      updatedAt: pastDate(1000),
    })
  );
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      uid: ALICE_UID,
      email: ALICE_EMAIL,
      displayName: "Alice Roy",
      role: "STUDENT",
      status: "PENDING_APPROVAL",
      invitationId: "inv_OV2026001",
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      className: "Class 10",
      batch: "Morning A",
      createdAt: pastDate(1000),
      updatedAt: pastDate(1000),
    })
  );

  // Alice cannot approve herself
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      status: "APPROVED",
      updatedAt: pastDate(500),
    })
  );
});

test("Student data isolation: attendance, published vs unpublished results, fees, homework, notices, routines", async () => {
  await seedApprovedStudent(ALICE_UID, ALICE_EMAIL, "OV2026001", "OV2026001", "Morning A");
  await seedApprovedStudent(BOB_UID, BOB_EMAIL, "OV2026002", "OV2026002", "Evening B");

  const admDb = adminContext().firestore();
  const ts = pastDate(5000);

  // Attendance for Alice and Bob
  await assertSucceeds(
    admDb.collection("attendance").doc("2026-12-03_OV2026001").set({
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      studentName: "Alice Roy",
      studentEmail: ALICE_EMAIL,
      studentUid: ALICE_UID,
      className: "Class 10",
      batch: "Morning A",
      dateKey: "2026-12-03",
      displayDate: "03/12/2026",
      monthKey: "2026-12",
      status: "PRESENT",
      remarks: "On time",
      editHistory: [],
      markedByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    admDb.collection("attendance").doc("2026-12-03_OV2026002").set({
      studentDocId: "OV2026002",
      studentId: "OV2026002",
      studentName: "Bob Sen",
      studentEmail: BOB_EMAIL,
      studentUid: BOB_UID,
      className: "Class 10",
      batch: "Evening B",
      dateKey: "2026-12-03",
      displayDate: "03/12/2026",
      monthKey: "2026-12",
      status: "ABSENT",
      markedByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Results: one published, one withheld for Alice
  await assertSucceeds(
    admDb.collection("results").doc("exam1_OV2026001").set({
      examId: "exam1",
      examName: "Unit Test 1",
      subject: "Computer Science",
      examDate: "01/12/2026",
      dateKey: "2026-12-01",
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      studentName: "Alice Roy",
      studentEmail: ALICE_EMAIL,
      studentUid: ALICE_UID,
      className: "Class 10",
      batch: "Morning A",
      maxMarks: 100,
      obtainedMarks: 92,
      percentage: 92,
      grade: "A+",
      passed: true,
      teacherRemarks: "Excellent work",
      published: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    admDb.collection("results").doc("exam2_OV2026001").set({
      examId: "exam2",
      examName: "Unit Test 2",
      subject: "Mathematics",
      examDate: "02/12/2026",
      dateKey: "2026-12-02",
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      studentName: "Alice Roy",
      studentEmail: ALICE_EMAIL,
      studentUid: ALICE_UID,
      className: "Class 10",
      batch: "Morning A",
      maxMarks: 100,
      obtainedMarks: 80,
      percentage: 80,
      grade: "A",
      passed: true,
      published: false,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Fee record for Alice
  await assertSucceeds(
    admDb.collection("fees").doc("fee_1").set({
      studentDocId: "OV2026001",
      studentId: "OV2026001",
      studentName: "Alice Roy",
      studentEmail: ALICE_EMAIL,
      studentUid: ALICE_UID,
      className: "Class 10",
      batch: "Morning A",
      feeType: "MONTHLY",
      feeLabel: "December 2026 Fee",
      paymentDate: "03/12/2026",
      dateKey: "2026-12-03",
      totalAmount: 1500,
      amountPaid: 1000,
      dueAmount: 500,
      paymentMethod: "UPI",
      receiptNumber: "REC-2026-001",
      remarks: "Part payment",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Batch-targeted homework, notices, routines
  await assertSucceeds(
    admDb.collection("homework").doc("hw_morning").set({
      title: "Python Loops",
      subject: "Computer",
      description: "Solve 5 loop exercises",
      assignedDate: "03/12/2026",
      deadlineDate: "05/12/2026",
      dateKey: "2026-12-03",
      batch: "Morning A",
      className: "Class 10",
      createdByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    admDb.collection("homework").doc("hw_evening").set({
      title: "Evening Batch Task",
      subject: "Math",
      description: "Evening only",
      assignedDate: "03/12/2026",
      deadlineDate: "05/12/2026",
      dateKey: "2026-12-03",
      batch: "Evening B",
      className: "Class 10",
      createdByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    admDb.collection("notices").doc("not_pub").set({
      title: "Winter Timing",
      message: "Classes start at 8:30 AM",
      targetBatch: "ALL",
      priority: "IMPORTANT",
      published: true,
      publishDate: "03/12/2026",
      createdByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertSucceeds(
    admDb.collection("notices").doc("not_draft").set({
      title: "Draft Notice",
      message: "Unpublished",
      targetBatch: "ALL",
      priority: "NORMAL",
      published: false,
      publishDate: "03/12/2026",
      createdByUid: ADMIN_UID,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    admDb.collection("class_routines").doc("rt_1").set({
      dayOfWeek: "Monday",
      dayOrder: 1,
      startTime: "08:30 AM",
      endTime: "09:30 AM",
      subject: "Computer Fundamentals",
      teacherName: "Admin Teacher",
      room: "Lab 1",
      batch: "Morning A",
      className: "Class 10",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  const aliceDb = studentContext(ALICE_UID, ALICE_EMAIL).firestore();

  // Alice CAN query her own records
  await assertSucceeds(aliceDb.collection("students").where("email", "==", ALICE_EMAIL).get());
  await assertSucceeds(aliceDb.collection("attendance").where("studentEmail", "==", ALICE_EMAIL).get());
  await assertSucceeds(
    aliceDb.collection("results")
      .where("studentEmail", "==", ALICE_EMAIL)
      .where("published", "==", true)
      .get()
  );
  await assertSucceeds(aliceDb.collection("fees").where("studentEmail", "==", ALICE_EMAIL).get());
  await assertSucceeds(aliceDb.collection("homework").where("batch", "in", ["Morning A", "ALL"]).get());
  await assertSucceeds(
    aliceDb.collection("notices")
      .where("published", "==", true)
      .where("targetBatch", "in", ["Morning A", "ALL"])
      .get()
  );
  await assertSucceeds(aliceDb.collection("class_routines").where("batch", "in", ["Morning A", "ALL"]).get());

  // Alice CANNOT read unpublished result, Bob's records, draft notices, evening homework, or activity logs
  await assertFails(aliceDb.collection("results").doc("exam2_OV2026001").get());
  await assertFails(aliceDb.collection("results").where("studentEmail", "==", ALICE_EMAIL).get()); // missing published==true
  await assertFails(aliceDb.collection("attendance").doc("2026-12-03_OV2026002").get());
  await assertFails(aliceDb.collection("students").doc("OV2026002").get());
  await assertFails(aliceDb.collection("students").get()); // unfiltered list rejected
  await assertFails(aliceDb.collection("notices").doc("not_draft").get());
  await assertFails(aliceDb.collection("homework").doc("hw_evening").get());
  await assertFails(aliceDb.collection("activity_logs").get());

  // Alice CANNOT modify attendance, results, fees, or students
  await assertFails(
    aliceDb.collection("attendance").doc("2026-12-03_OV2026001").update({
      status: "LATE",
      updatedAt: pastDate(100),
    })
  );
  await assertFails(
    aliceDb.collection("fees").doc("fee_1").update({
      dueAmount: 0,
      amountPaid: 1500,
      updatedAt: pastDate(100),
    })
  );
  await assertFails(
    aliceDb.collection("results").doc("exam1_OV2026001").update({
      obtainedMarks: 100,
      updatedAt: pastDate(100),
    })
  );
});
