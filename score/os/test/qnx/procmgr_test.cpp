/********************************************************************************
 * Copyright (c) 2025 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/
#include "score/os/errno.h"
#include "score/os/mocklib/qnx/mock_procmgr.h"
#include "score/os/mocklib/qnx/mock_procmgr_daemon_raw.h"
#include "score/os/qnx/procmgr_impl.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <limits>

namespace
{

using ::testing::Return;
using ::testing::StrictMock;
using ::testing::Test;

constexpr pid_t kCurrentPid{0};
constexpr pid_t kValidHandle{30U};
constexpr pid_t kInvalidPid{INT_MAX};

// Mock test – uses ObjectSeam to inject a full MockProcMgr (tests the mock hook-up).
// Real-impl test – uses the ProcMgrImpl to test the procmgr behavior.
class ProcMgrImplTest : public Test
{
    void SetUp() override
    {
        score::os::ProcMgr::set_testing_instance(procmgrmock);
    };
    void TearDown() override
    {
        score::os::ProcMgr::restore_instance();
    };

  protected:
    score::os::ProcMgrImpl procmgr;
    score::os::MockProcMgr procmgrmock;
};

// Real-impl test – uses the link-time seam to mock raw process manager
// QNX syscalls, so ProcMgrImpl is exercised end-to-end.
struct ProcMgrRealImplDaemonTest : public Test
{
    void SetUp() override
    {
        initial_errno_ = score::os::geterrno();
        score::os::seterrno(0);
        score::os::SetProcMgrDaemonRawMock(&daemon_raw_mock_);
    };
    void TearDown() override
    {
        score::os::SetProcMgrDaemonRawMock(nullptr);
        score::os::seterrno(initial_errno_);
    };

    StrictMock<score::os::MockProcMgrDaemonRaw> daemon_raw_mock_;
    std::int32_t initial_errno_{};
};

TEST_F(ProcMgrImplTest, procmgr_ability)
{
    EXPECT_CALL(procmgrmock, procmgr_ability(kCurrentPid, PROCMGR_AID_EOL));
    score::os::ProcMgr::instance().procmgr_ability(kCurrentPid, PROCMGR_AID_EOL);
}

TEST_F(ProcMgrImplTest, procmgr_subrange_fails)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_ability returns a failure result when PROCMGR_AOP_SUBRANGE is "
                   "passed without subrange arguments.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    auto result = procmgr.procmgr_ability(kCurrentPid, PROCMGR_AID_EOL | PROCMGR_AOP_SUBRANGE);
    EXPECT_FALSE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_generic_invalid_pid_fails)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_ability returns a failure result when invoked with an invalid "
                   "process ID.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    auto result = procmgr.procmgr_ability(kInvalidPid, PROCMGR_AID_EOL);
    EXPECT_FALSE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_invalid_ability_fails)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_ability returns a failure result when given an invalid ability "
                   "flag combination.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    auto result = procmgr.procmgr_ability(
        kCurrentPid, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PUBLIC_CHANNEL | PROCMGR_AID_UNCREATED);
    EXPECT_FALSE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_generic_succeeds)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_ability succeeds for the current process with valid generic "
                   "ability flags.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    auto result = procmgr.procmgr_ability(kCurrentPid, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_EOL);
    EXPECT_TRUE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_specific_succeeds)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_ability succeeds for the current process when allowing "
                   "PROCMGR_AID_PUBLIC_CHANNEL.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    auto result =
        procmgr.procmgr_ability(kCurrentPid, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PUBLIC_CHANNEL);
    EXPECT_TRUE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_ability_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that the subrange overload of ProcMgrImpl::procmgr_ability succeeds for the current process "
                   "with valid subrange parameters.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    auto result = procmgr.procmgr_ability(
        kCurrentPid,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SPAWN_SETUID,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN_SETUID,
        10000U,
        ~0U,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    EXPECT_TRUE(result.has_value());
}

TEST_F(ProcMgrImplTest, procmgr_ability_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that the subrange overload of ProcMgrImpl::procmgr_ability returns kNoSuchProcess for an "
                   "invalid process ID.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    auto result = procmgr.procmgr_ability(kInvalidPid, PROCMGR_AID_EOL, 0U, 0U, 0U, PROCMGR_AID_EOL);
    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::os::Error::Code::kNoSuchProcess);
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_daemon_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_daemon forwards status and flags to the underlying syscall and "
                   "returns success when the syscall returns zero.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    EXPECT_CALL(daemon_raw_mock_,
                procmgr_daemon(kCurrentPid,
                               PROCMGR_DAEMON_KEEPUMASK | PROCMGR_DAEMON_NOCHDIR | PROCMGR_DAEMON_NOCLOSE |
                                   PROCMGR_DAEMON_NODEVNULL))
        .WillOnce(Return(0));

    auto result = score::os::ProcMgr::instance().procmgr_daemon(
        kCurrentPid,
        PROCMGR_DAEMON_KEEPUMASK | PROCMGR_DAEMON_NOCHDIR | PROCMGR_DAEMON_NOCLOSE | PROCMGR_DAEMON_NODEVNULL);
    EXPECT_TRUE(result.has_value());
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_daemon_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_daemon returns the error reported by the underlying syscall.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    EXPECT_CALL(daemon_raw_mock_, procmgr_daemon(kCurrentPid, 0U))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([]() {
                                       score::os::seterrno(EINVAL);
                                   }),
                                   Return(-1)));

    auto result = score::os::ProcMgr::instance().procmgr_daemon(kCurrentPid, 0U);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::os::Error::Code::kInvalidArgument);
    EXPECT_EQ(result.error().GetOsDependentErrorCode(), EINVAL);
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_event_notify_add_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_event_notify_add returns the error reported by the underlying "
                   "syscall.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_add(0xFFFFFFFF, ::testing::_))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([]() {
                                       score::os::seterrno(EINVAL);
                                   }),
                                   Return(-1)));

    auto result = score::os::ProcMgr::instance().procmgr_event_notify_add(0xFFFFFFFF, &event);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::os::Error::Code::kInvalidArgument);
    EXPECT_EQ(result.error().GetOsDependentErrorCode(), EINVAL);
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_event_notify_add_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_event_notify_add forwards flags and event to the underlying "
                   "syscall and returns the registration handle on success.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_CREATE, ::testing::_))
        .WillOnce(Return(kValidHandle));

    auto result = score::os::ProcMgr::instance().procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_CREATE, &event);
    EXPECT_TRUE(result.has_value());
    if (result.has_value())
    {
        EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_delete(kValidHandle)).WillOnce(Return(0));

        // Clean up by deleting the notification
        score::os::ProcMgr::instance().procmgr_event_notify_delete(result.value());
    }
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_event_notify_delete_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_event_notify_delete delegates handle deletion to the underlying "
                   "syscall and returns success when it returns zero.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, ::testing::_))
        .WillOnce(Return(kValidHandle));
    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_delete(kValidHandle)).WillOnce(Return(0));

    auto add_result = score::os::ProcMgr::instance().procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, &event);
    ASSERT_TRUE(add_result.has_value());

    auto delete_result = score::os::ProcMgr::instance().procmgr_event_notify_delete(add_result.value());
    EXPECT_TRUE(delete_result.has_value());
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_event_notify_delete_failure)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__osal__asil_b_operation_delegation, comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_event_notify_delete succeeds on the first deletion and returns "
                   "the reported error when deleting an already deleted handle.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, ::testing::_))
        .WillOnce(Return(kValidHandle));
    EXPECT_CALL(daemon_raw_mock_, procmgr_event_notify_delete(kValidHandle))
        .WillOnce(Return(0))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([]() {
                                       score::os::seterrno(ESRCH);
                                   }),
                                   Return(-1)));

    auto add_result = score::os::ProcMgr::instance().procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, &event);
    ASSERT_TRUE(add_result.has_value());

    // First delete should succeed
    auto first_delete = score::os::ProcMgr::instance().procmgr_event_notify_delete(add_result.value());
    EXPECT_TRUE(first_delete.has_value());

    // Second delete of same handle should fail (already deleted)
    auto second_delete = score::os::ProcMgr::instance().procmgr_event_notify_delete(add_result.value());
    ASSERT_FALSE(second_delete.has_value());
    EXPECT_EQ(second_delete.error(), score::os::Error::Code::kNoSuchProcess);
    EXPECT_EQ(second_delete.error().GetOsDependentErrorCode(), ESRCH);
}

TEST_F(ProcMgrImplTest, procmgr_event_notify_add_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_event_notify_add returns a failure result when passed a null "
                   "sigevent pointer.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    // Pass nullptr to trigger error
    auto result = procmgr.procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, nullptr);
    EXPECT_FALSE(result.has_value());
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_value_notify_add_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_value_notify_add succeeds when registering a valid value "
                   "notification for PROCMGR_VALUE_FREE_MEM.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 0, 0U, ::testing::_))
        .WillOnce(Return(kValidHandle));

    auto result = score::os::ProcMgr::instance().procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 0, 0U, &event);
    EXPECT_TRUE(result.has_value());
    if (result.has_value())
    {
        EXPECT_EQ(result.value(), kValidHandle);
    }
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_value_notify_add_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_value_notify_add returns a failure result when given an invalid "
                   "value type.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_value_notify_add(0xFFFFFFFF, 0, 0U, ::testing::_))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([]() {
                                       score::os::seterrno(EINVAL);
                                   }),
                                   Return(-1)));

    auto result = score::os::ProcMgr::instance().procmgr_value_notify_add(0xFFFFFFFF, 0, 0U, &event);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::os::Error::Code::kInvalidArgument);
    EXPECT_EQ(result.error().GetOsDependentErrorCode(), EINVAL);
}

TEST_F(ProcMgrImplTest, procmgr_value_notify_add_failure_nullptr_event)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_value_notify_add returns a failure result when passed a null "
                   "sigevent pointer.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    auto result = procmgr.procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 0, 0, nullptr);
    EXPECT_FALSE(result.has_value());
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_value_current_success)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_operation_delegation");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_value_current succeeds and returns a value for a registered "
                   "notification ID.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "equivalence-classes");

    sigevent event{};
    event.sigev_notify = SIGEV_PULSE;

    EXPECT_CALL(daemon_raw_mock_, procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 0, 0U, ::testing::_))
        .WillOnce(Return(kValidHandle));
    EXPECT_CALL(daemon_raw_mock_, procmgr_value_current(kValidHandle)).WillOnce(Return(123U));

    auto add_result = score::os::ProcMgr::instance().procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 0, 0U, &event);
    ASSERT_TRUE(add_result.has_value());

    auto current_result = score::os::ProcMgr::instance().procmgr_value_current(add_result.value());
    ASSERT_TRUE(current_result.has_value());
    EXPECT_EQ(current_result.value(), 123U);
}

TEST_F(ProcMgrRealImplDaemonTest, procmgr_value_current_failure)
{
    RecordProperty("PartiallyVerifies", "comp_req__osal__asil_b_error_reporting");
    RecordProperty("Description",
                   "Check that ProcMgrImpl::procmgr_value_current returns a failure result for an invalid "
                   "notification ID.");
    RecordProperty("TestType", "interface-test");
    RecordProperty("DerivationTechnique", "boundary-values");

    EXPECT_CALL(daemon_raw_mock_, procmgr_value_current(-999))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([]() {
                                       score::os::seterrno(EINVAL);
                                   }),
                                   Return(std::numeric_limits<std::uint64_t>::max())));

    auto result = score::os::ProcMgr::instance().procmgr_value_current(-999);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::os::Error::Code::kInvalidArgument);
    EXPECT_EQ(result.error().GetOsDependentErrorCode(), EINVAL);
}

}  // namespace
